using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Shell;
using System.Windows.Threading;
using WinSecurePC.Core;
using Forms = System.Windows.Forms;

namespace WinSecurePC.Widget
{
    public sealed class CountryPolicyRow
    {
        public string Code { get; set; }
        public string Name { get; set; }
        public string GroupLabel { get; set; }
        public string DefaultPolicyLabel { get; set; }
        public string ActiveStatusLabel { get; set; }
        public bool IsBlocked { get; set; }
        public bool IsFveyAlly { get; set; }
        public bool IsCustomAdded { get; set; }
    }

    public sealed class AllowlistRow
    {
        public string Id { get; set; }
        public string Kind { get; set; }
        public string Value { get; set; }
        public string ExpiryLabel { get; set; }
        public string Note { get; set; }
    }

    public sealed class CountryOptionItem
    {
        public string Code { get; set; }
        public string Display { get; set; }
        public override string ToString() { return Display; }
    }

    public sealed class ForensicTargetOption
    {
        public int Pid { get; set; }
        public string ProcessName { get; set; }
        public string ProcessPath { get; set; }
        public string Display { get; set; }
        public override string ToString() { return Display; }
    }

    public sealed class MainWidgetWindow : Window, IForensicContextHost
    {
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern uint RegisterWindowMessage(string lpString);

        private sealed class GridSortState
        {
            public string SortMemberPath;
            public ListSortDirection Direction;
        }

        private readonly string _baseDir;
        private readonly bool _suppressOsTrayIcons;
        private uint _wmTaskbarCreated;
        private Forms.ContextMenuStrip _trayContextMenu;
        private Forms.ToolStripMenuItem _trayStatusMenuItem;
        private Forms.ToolStripItem _trayForensicsNetworkItem;
        private Forms.ToolStripItem _trayForensicsLocalItem;
        private ConnectionTrackerEngine _localEngine;
        private volatile bool _usingRemoteService;
        private readonly NetworkProfileInspector _localNetFallback = new NetworkProfileInspector();
        private ForensicTransferStore _localForensicFallback;
        private LlmDefenseEngine _localLlmFallback;
        private volatile string _remoteServiceVersion = "";
        private bool _localLockdownOverrideActive;
        private string _localLockdownOverrideSinceUtcIso;

        // Single System Tray Shield Logo icon only
        private Forms.NotifyIcon _trayIcon;
        private ShieldVisualState _currentTrayState = (ShieldVisualState)(-1);
        private bool _trayHookRegistered;
        private IntPtr _hookedHwnd = IntPtr.Zero;
        private DateTime _lastTrayShowUtc = DateTime.MinValue;
        private DispatcherTimer _uiTimer;

        private bool _isBannerMode;
        private bool _isHiddenInTray;
        private bool _isFullScreen;
        private Rect _restoreNormalBounds = new Rect(30, 32, 1860, 860);
        private bool _initialAutoWidthApplied;

        private bool _bannerDragPending;
        private Point _bannerDragStartScreenPt;
        private double _savedBannerLeft;
        private double _savedBannerTop;
        private bool _hasSavedBannerPosition;

        private int _activeTabIndex; // 0=Live, 1=Blocked, 2=Logging, 3=Regions/FVEY, 4=Allowlist/System
        public int ActiveTabIndex
        {
            get { return _activeTabIndex; }
        }
        private bool _forceExit;
        private TelemetrySnapshot _lastSnapshot;
        private bool _suppressCheckEvents;
        private readonly object _backendSync = new object();
        private int _refreshInFlight;
        private DateTime _lastServiceReconnectProbeUtc = DateTime.MinValue;
        private bool _showcaseServiceMode;

        // Administrator privilege session ticket (required for mutating rules/policies/logs)
        private string _adminSessionTicket;
        private DateTime _adminTicketExpiresUtc = DateTime.MinValue;
        private int _uacPromptInFlight;

        // Remember user-selected column sort per DataGrid across 1.5s live updates
        private readonly Dictionary<DataGrid, GridSortState> _gridSortStates = new Dictionary<DataGrid, GridSortState>();

        // Root layout containers
        private Border _outerBorder;
        private Grid _bannerRoot;
        private Grid _expandedRoot;

        // Movable Always-on-Top Banner controls (shown on Minimize): [Logo, "FW:", "Live:", "LAN:", "Blocked:", "Logged:", "X"]
        private ContentControl _bannerShieldHost;
        private SolidColorBrush _lastBannerShieldBrush;
        private SolidColorBrush _steadyModeShieldBrush = WidgetTheme.BrushEmerald;
        private ShieldVisualState _steadyTrayShieldState = ShieldVisualState.Enforcing;
        private TextBlock _bannerFwVal;
        private Border _bannerLivePill;
        private TextBlock _bannerActiveVal;
        private Border _bannerLanPill;
        private TextBlock _bannerLanVal;
        private Border _bannerOutBlockPill;
        private TextBlock _bannerOutBlockVal;
        private Border _bannerLoggedPill;
        private TextBlock _bannerLoggedVal;
        private int _bannerPendingClickTab = -1;
        private string _lastBannerTextSig = "";

        // Minimized Blocked-Traffic Color Flashing state (Outbound = Crimson Red, Inbound = Amber Gold)
        private const double BlockFlashDurationSeconds = 15.0;
        private bool _hasBlockCounterBaseline;
        private long _prevTotalBlockedOutbound;
        private long _prevTotalBlockedInbound;
        private long _prevMaxBlockedEventSeq;
        private DateTime _lastOutboundBlockDetectedUtc = DateTime.MinValue;
        private DateTime _lastInboundBlockDetectedUtc = DateTime.MinValue;
        private DateTime _outboundFlashUntilUtc = DateTime.MinValue;
        private DateTime _inboundFlashUntilUtc = DateTime.MinValue;
        private DispatcherTimer _bannerFlashTimer;
        private int _bannerFlashTick;

        public bool IsOutboundBlockFlashing
        {
            get { return _isBannerMode && DateTime.UtcNow < _outboundFlashUntilUtc; }
        }

        public bool IsInboundBlockFlashing
        {
            get { return _isBannerMode && DateTime.UtcNow < _inboundFlashUntilUtc; }
        }

        // Expanded Enterprise Header controls + Top-Row Clickable Connection Status Pills
        private ContentControl _expShieldHost;
        private Border _expModeBadge;
        private TextBlock _expModeText;
        private Button _expNicBtn;
        private Border _expNicPill;
        private TextBlock _expNicText;
        private Button _expWanBtn;
        private Border _expWanPill;
        private TextBlock _expWanText;
        private Grid _expContentHost;
        private Border _expFooterBorder;
        private GeoIpDatabase _clientFallbackGeoDb;
        private PublicIpConsensusResult _clientPublicIpConsensus;
        private DateTime _lastClientPublicIpProbeUtc = DateTime.MinValue;
        private string _lastClientPublicIpBindSig = "";
        private int _clientPublicIpProbeInFlight;
        private Grid _nicDropdownBackdrop;
        private Border _nicDropdownCard;
        private StackPanel _nicDropdownRowsHost;
        private TextBlock _nicDropdownCountBadge;
        private Border _headerBorder;
        private Border _emergencyLockdownBanner;
        private TextBlock _emergencyLockdownBannerText;
        private Button _emergencyStopSignBtn;
        private Border _expSpeedPill;
        private TextBlock _expRxSpeedText;
        private TextBlock _expTxSpeedText;
        private Button _expTotalDataBtn;
        private TextBlock _expTotalDataValText;
        private Border _expProfileBadge;
        private TextBlock _expProfileText;
        private Button _topLivePillBtn;
        private TextBlock _topLivePillCount;
        private Button _topLanPillBtn;
        private TextBlock _topLanPillCount;
        private Button _topBlockedPillBtn;
        private TextBlock _topBlockedPillCount;
        private Button _topLoggedPillBtn;
        private TextBlock _topLoggedPillCount;
        private Button _expFullScreenBtn;

        // View tabs + Unified Deck + Tactical Sub-Toolbar (Quick Block + Live Filter + Analyze + Reset Columns + Pause)
        private Button[] _tabButtons;
        private string[] _baseTabTitles;
        private LicenseActivationControl _licenseFullLockOverlay;
        private MandatoryAuthenticationOverlayControl _mandatoryAuthOverlay;
        private bool _isCompactAuthWindowMode;
        private bool _isTransitioningToMinimizedBanner;
        private bool _isFullLicenseLocked;
        public MandatoryAuthenticationOverlayControl MandatoryAuthOverlay { get { return _mandatoryAuthOverlay; } }
        public Border HeaderBannerBorderForVerify { get { return _headerBorder; } }
        public bool IsCompactAuthWindowModeForVerify { get { return _isCompactAuthWindowMode; } }
        public Visibility BannerRootVisibilityForVerify { get { return _bannerRoot != null ? _bannerRoot.Visibility : Visibility.Collapsed; } }
        public Visibility ExpandedRootVisibilityForVerify { get { return _expandedRoot != null ? _expandedRoot.Visibility : Visibility.Collapsed; } }
        public bool IsHiddenInTrayForVerify { get { return _isHiddenInTray; } }
        public int ParkedSecondaryWindowCountForVerify { get { return _parkedSecondaryWindows.Count; } }
        public ShieldVisualState CurrentTrayShieldStateForVerify { get { return _currentTrayState; } }
        public ShieldVisualState SteadyTrayShieldStateForVerify { get { return _steadyTrayShieldState; } }

        private sealed class ParkedSecondaryWindowState
        {
            public Window WindowRef;
            public Window OriginalOwner;
            public double Left;
            public double Top;
            public double Width;
            public double Height;
            public WindowState SavedWindowState;
            public bool SavedShowInTaskbar;
            public bool SavedTopmost;
            public bool WasLiveMapFullscreen;
            public Rect LiveMapRestoreBounds;
            public bool IsClosed;
        }

        private readonly List<ParkedSecondaryWindowState> _parkedSecondaryWindows = new List<ParkedSecondaryWindowState>();

        public static bool IsWindowHwndAlive(Window win)
        {
            if (win == null) return false;
            try
            {
                return new WindowInteropHelper(win).Handle != IntPtr.Zero;
            }
            catch
            {
                return false;
            }
        }
        private int _activeLicenseTierLevel = 3;
        private string _activeAccountSessionToken = "";
        private ActiveAccountContextDto _activeAccountContext;
        private string _lastAppliedAccountContextSignature;
        private bool _forceIsolatedLocalBackendForVerify;
        private bool _isConsoleLockedByMinimize;
        private string _lastTrayTooltipSummary = "";
        private string _lastTrayMenuStatusSummary = "";
        public int ActiveTabIndexForVerify { get { return _activeTabIndex; } }
        public bool IsBannerModeForVerify { get { return _isBannerMode; } }
        public bool IsFullScreenModeForVerify { get { return _isFullScreen; } }
        public bool IsSidebarDockedRightForVerify { get { return _mainNavBarBorder != null && Grid.GetColumn(_mainNavBarBorder) == 1; } }
        public Border MainNavBarBorderForVerify { get { return _mainNavBarBorder; } }
        public string MinimizedBannerSummaryForVerify { get { return _lastBannerTextSig ?? ""; } }
        public string TrayTooltipSummaryForVerify { get { return _lastTrayTooltipSummary ?? ""; } }
        public string TrayMenuStatusSummaryForVerify { get { return _lastTrayMenuStatusSummary ?? ""; } }
        public bool IsBannerActivelyFlashingForVerify { get { return _isBannerMode && (DateTime.UtcNow < _outboundFlashUntilUtc || DateTime.UtcNow < _inboundFlashUntilUtc); } }
        public bool IsConsoleLockedAtAuthGate
        {
            get
            {
                if (_showcaseServiceMode || _isFullLicenseLocked) return false;
                return (_mandatoryAuthOverlay != null && _mandatoryAuthOverlay.Visibility == Visibility.Visible) ||
                       (_activeAccountContext != null && !_activeAccountContext.IsAuthenticated) ||
                       _isConsoleLockedByMinimize;
            }
        }
        private Button _hdrAccountBadgeBtn;
        private LiveAiAvatarDockControl _liveAiAvatarDock;
        private bool _isAiAvatarEnabled;
        private StackPanel _unifiedTopSubTabsPanel;
        private StackPanel _topInlineToolbarGroup;
        private Border _topSubNavBannerBorder;
        private Border _subSubDropdownBorder;
        private StackPanel _subSubDropdownPanel;
        private ColumnDefinition _leftSidebarColDef;
        private ColumnDefinition _workspaceMainColDef;
        private Grid _workspaceRightColumnGrid;
        private WidgetTheme.SidebarThreeSectionPanel _sidebarSectionsPanel;
        private readonly Border[] _sidebarDividerLines = new Border[2];
        private readonly WidgetTheme.SidebarSectionStackPanel[] _sidebarSectionStacks = new WidgetTheme.SidebarSectionStackPanel[3];
        private ScrollViewer _leftSidebarTopScroll;
        private StackPanel _bottomMainTabStrip;
        private Grid _bottomOuterSidebarHost;
        private readonly Border[] _leftSidebarSectionBorders = new Border[3];
        private Button _leftSidebarCollapseBtn;
        private bool _isLeftSidebarCollapsed;
        private SubscriptionAdminWorkspaceControl _adminMainWorkspace;
        private Button _liveAnalyzeBtn;
        private Button _blockedAnalyzeBtn;
        private Button _loggingAnalyzeBtn;
        private TextBlock _nicDropdownFooterNote;
        private Grid _cardDeckHost;
        private Border _cardDeckFrontBorder;
        private Border _tacticalSubToolbar;
        private TextBox _quickBlockBox;
        private TextBox _searchBox;
        private CheckBox _chkPauseTables;
        private bool _pauseLiveTables;
        private readonly Dictionary<DataGrid, List<double>> _initialColMinWidths = new Dictionary<DataGrid, List<double>>();
        private Grid[] _tabPanels;

        // Tab 0: Live Connections (in-place ObservableCollection prevents row/scroll/column jumping)
        private DataGrid _liveGrid;
        private Border _liveTopActionStrip;
        private TextBlock _liveCheckedCountBadge;
        private readonly ObservableCollection<ConnectionRecord> _liveRows = new ObservableCollection<ConnectionRecord>();
        private readonly HashSet<string> _checkedLiveKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Tab 1: Blocked
        private DataGrid _blockedGrid;
        private Border _blockedTopActionStrip;
        private TextBlock _blockedCheckedCountBadge;
        private readonly ObservableCollection<FirewallEventRecord> _blockedRows = new ObservableCollection<FirewallEventRecord>();
        private readonly HashSet<string> _checkedBlockedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Tab 2: Logging (with pinned/collapsible Blue Team filter drop-down row)
        private bool _isLogFilterPinned = true;
        private bool _isLogFilterExpanded = true;
        private Border _logFilterExpandedCard;
        private Border _logFilterCollapsedBar;
        private Button _logPinBtn;
        private Button _logHideBtn;
        private TextBox _logFromBox;
        private TextBox _logToBox;
        private ComboBox _logTimeframeCombo;
        private bool _suppressLogTimeframeSync;
        private ComboBox _logServiceCombo;
        private TextBox _logDstBox;
        private TextBox _logDomainBox;
        private TextBox _logProcessBox;
        private Button _logVerdictCycleBtn;
        private int _logVerdictIdx;
        private static readonly string[] LogVerdicts = new string[] { "ALL", "BLOCKED", "ALLOWED", "MONITOR" };
        private Button _logDirCycleBtn;
        private int _logDirIdx;
        private static readonly string[] LogDirections = new string[] { "ALL", "OUT", "IN" };

        private static string FormatLogVerdictButtonLabel(string code)
        {
            if (string.Equals(code, "MONITOR", StringComparison.OrdinalIgnoreCase))
            {
                return "Verdict: LOGGED (Non-FVEY)";
            }
            return "Verdict: " + (code ?? "ALL");
        }
        private DataGrid _loggingGrid;
        private Border _loggingTopActionStrip;
        private TextBlock _loggingCheckedCountBadge;
        private readonly HashSet<string> _checkedLoggingKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private TextBlock _loggingSummaryText;
        private List<ConnectionRecord> _currentLogResults = new List<ConnectionRecord>();
        private bool _loggingShowcaseLocked;

        // Tab 3: Region & FVEY Policy
        private CheckBox _chkChina;
        private CheckBox _chkRussia;
        private CheckBox _chkIran;
        private CheckBox _chkMiddleEast;
        private CheckBox _chkApac;
        private CheckBox _chkDomains;
        private CheckBox _chkAdDomains;
        private WrapPanel _customRegionsWrap;
        private TextBlock _customRegionsEmptyHint;
        private ComboBox _addRegionCombo;
        private TextBox _addRegionCodeBox;
        private TextBox _addRegionLabelBox;
        private DataGrid _countryGrid;

        // Tab 4: Allowlist & System Diagnostics
        private DataGrid _allowGrid;
        private Button _allowKindCycleBtn;
        private int _allowKindIdx;
        private static readonly string[] AllowKinds = new string[] { "Ip", "Cidr", "IpRange", "Domain", "Process" };
        private TextBox _allowValueBox;
        private Button _allowDurationCycleBtn;
        private int _allowDurationIdx;
        private static readonly string[] AllowDurations = new string[] { "15 Minutes", "Permanent" };
        private TextBlock _sysDiagSummary;
        public string AllowlistBannerTextForVerify { get { return _sysDiagSummary != null ? (_sysDiagSummary.Text ?? "") : ""; } }
        public ComboBox LoggingTimeframeComboForVerify { get { return _logTimeframeCombo; } }

        // Tab 5: Forensics (0: Network Traffic Analysis, 1: Local System Analysis, 2: Data Tracker, 3: Forensic Heatmaps)
        private Border _mainNavBarBorder;
        private Border _forensicsSubNavBorder;
        private bool _surfaceColorFastRefreshQueued;
        private ForensicsWorkspaceControl _forensicsWorkspace;
        private ForensicDataTransferPanel _forensicTransferPanel;
        private ForensicHeatmapsWorkspaceControl _forensicHeatmapsWorkspace;
        private Button[] _trafficSubTabBtns;
        private Border[] _trafficSubViewBorders;
        private int _trafficSubViewIndex;
        private bool _forensicTransferShowcaseLocked;
        private bool _forensicHeatmapsShowcaseLocked;
        private int _forensicQuerySeq;

        // Tab 9: Access Logging (Multi-Viewpoint Host Access, SSH/RDP & Privilege Topology)
        private AccessFlowWorkspaceControl _accessWorkspace;
        private bool _accessShowcaseLocked;
        private DateTime _lastAccessAutoSyncUtc = DateTime.MinValue;

        // Tab 10: Settings & High-Efficiency Software Logs Manager
        private SettingsWorkspaceControl _settingsWorkspace;
        private bool _settingsShowcaseLocked;

        // Tab 11: Multi-Agent Defensive Forensics LLM Deck (Hidden unless Activate LLM is ON)
        private LlmWorkspaceControl _llmWorkspace;
        private WarmachineBottomResourceBannerControl _warmachineBottomBanner;
        private DateTime _lastBannerTelemetryPollUtc = DateTime.MinValue;
        private int _bannerTelemetryInFlight;
        private bool _bannerShowcaseLocked;
        private bool _lastKnownLlmSweeping;
        private bool _lastKnownLlmAuto;
        private DateTime _pendingLlmModeMutationUntilUtc = DateTime.MinValue;
        private Grid _topHeaderGrid;
        private ColumnDefinition _topHeaderColLeft;
        private ColumnDefinition _topHeaderColCenter;
        private ColumnDefinition _topHeaderColRight;
        private StackPanel _topHeaderLeftGroup;
        private StackPanel _topHeaderTitleStack;
        private Button _headerBrandAboutBtn;
        private StackPanel _topHeaderRightGroup;
        private bool _wasLlmSweepInProgress;
        private DateTime _lastLlmOverviewRefreshUtc = DateTime.MinValue;

        // Tab 12: v5.0.0 Threat Vault, System/Boot Baseline, Trip Wires, Decoy Port Sandboxes & WhitePapers
        private ThreatVaultWorkspaceControl _threatVaultWorkspace;
        private DateTime _lastThreatVaultRefreshUtc = DateTime.MinValue;
        private int _threatVaultRefreshInFlight;

        // Tab 13: v6.2.1 Customizable LIVE & Timeframe-Focused Analyst & Forensics Main Dashboard
        private ExecutiveDashboardWorkspaceControl _executiveDashboardWorkspace;
        private DateTime _lastExecutiveDashboardAutoSyncUtc = DateTime.MinValue;
        private bool _executiveDashboardShowcaseLocked;
        private int _execDashQuerySeq;

        public ExecutiveDashboardWorkspaceControl ExecutiveDashboardWorkspace
        {
            get { return _executiveDashboardWorkspace; }
        }

        public ThreatVaultWorkspaceControl ThreatVaultWorkspace
        {
            get { return _threatVaultWorkspace; }
        }

        public LlmWorkspaceControl LlmWorkspace
        {
            get { return _llmWorkspace; }
        }

        public WarmachineBottomResourceBannerControl WarmachineBottomBanner
        {
            get { return _warmachineBottomBanner; }
        }

        public SettingsWorkspaceControl SettingsWorkspace
        {
            get { return _settingsWorkspace; }
        }

        public ForensicsWorkspaceControl ForensicsWorkspace
        {
            get { return _forensicsWorkspace; }
        }

        public ForensicDataTransferPanel ForensicTransferPanel
        {
            get { return _forensicTransferPanel; }
        }

        public ForensicHeatmapsWorkspaceControl ForensicHeatmapsWorkspace
        {
            get { return _forensicHeatmapsWorkspace; }
        }

        public AccessFlowWorkspaceControl AccessWorkspace
        {
            get { return _accessWorkspace; }
        }

        public Button HeaderBrandAboutButton
        {
            get { return _headerBrandAboutBtn; }
        }

        public Button[] ForensicsSubTabButtons
        {
            get { return _trafficSubTabBtns; }
        }

        public int ActiveForensicsSubViewIndex
        {
            get { return _trafficSubViewIndex; }
        }

        public bool IsLlmDashboardUiVisible
        {
            get
            {
                return _tabButtons != null &&
                       _tabButtons.Length > 11 &&
                       _tabButtons[11] != null &&
                       _tabButtons[11].Visibility == Visibility.Visible;
            }
        }

        // Tab 6: SecurePC v6 Executive About Page & CNSA 2.0 Post-Quantum Vault Telemetry
        private TextBlock _aboutPqcCalloutTierText;
        private Border _aboutPqcVerifyBanner;
        private TextBlock _aboutPqcVerifyBannerText;
        private TextBlock _aboutStatPqcVal;
        private TextBlock _aboutStatPqcSub;
        private TextBlock _aboutStatLogsVal;
        private TextBlock _aboutStatLogsSub;
        private TextBlock _aboutStatInstallVal;
        private TextBlock _aboutStatInstallSub;
        private TextBlock _aboutStatUpdateVal;
        private TextBlock _aboutStatUpdateSub;
        private TextBlock _aboutStatOsVal;
        private TextBlock _aboutStatOsSub;
        private TextBlock _aboutStatVaultVal;
        private TextBlock _aboutStatVaultSub;
        private Border _aboutGhBadgeBorder;
        private TextBlock _aboutGhBadgeText;
        private TextBlock _aboutGhDetailText;
        private Button _aboutGhCheckBtn;
        private DataGrid _aboutInterfacesGrid;
        private TextBlock _aboutInterfacesSummaryBadge;
        private int _ghCheckInFlight;

        // Tab 1 Blocked: Ack Watermark & Direction Drill-Down state
        private bool _showAckedBlockedHistory = true;
        private CheckBox _chkShowAckedHistory;
        private Button _blockedDirCycleBtn;
        private int _blockedDirIdx;
        private static readonly string[] BlockedDirFilters = new string[] { "ALL", "OUT", "IN" };
        private Button _ackAlertsBtn;
        private Button _hdrAckAlertsBtn;
        private string _lastHdrAckLabel = "";
        private string _lastFooterAckLabel = "";

        // Tab 7: Local Network (LAN & Virtual Switches)
        private DataGrid _lanGrid;
        private Border _lanTopActionStrip;
        private TextBlock _lanCheckedCountBadge;
        private readonly HashSet<string> _checkedLanKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private TextBlock _lanSummaryText;

        // Tab 8: Ignored UI Noise Suppression (100% WFP + Audit Logging Active)
        private DataGrid _ignoredGrid;
        private TextBlock _ignoredSummaryText;
        private Button _ignoreScopeCycleBtn;
        private int _ignoreScopeIdx;
        private static readonly string[] IgnoreScopes = new string[] { "Auto", "Process+Target", "Domain", "IP:Port" };

        // Footer bar
        private TextBlock _footerLeftText;
        private TextBlock _footerRightText;

        private double _savedExpandedWidth = 1860;
        private double _savedExpandedHeight = 860;
        private double _savedExpandedLeft;
        private double _savedExpandedTop;
        private bool _hasSavedExpandedPosition;
        private bool _suppressSizeTracking;
        private DispatcherTimer _windowSizeSaveTimer;
        private SessionCaptureServer _sessionCaptureServer;

        public MainWidgetWindow(string baseDir, bool startClosedInSystemTray)
            : this(baseDir, startClosedInSystemTray, false)
        {
        }

        public MainWidgetWindow(string baseDir, bool startHiddenInSystemTray, bool suppressOsTrayIcons)
        {
            _baseDir = baseDir;
            _isHiddenInTray = startHiddenInSystemTray;
            if (startHiddenInSystemTray)
            {
                _isConsoleLockedByMinimize = true;
            }
            _isBannerMode = false;
            _suppressOsTrayIcons = suppressOsTrayIcons;

            if (UserDisplaySettings.Current.SavedWindowWidth >= 1100.0)
            {
                _savedExpandedWidth = UserDisplaySettings.Current.SavedWindowWidth;
            }
            if (UserDisplaySettings.Current.SavedWindowHeight >= 560.0)
            {
                _savedExpandedHeight = UserDisplaySettings.Current.SavedWindowHeight;
            }
            _restoreNormalBounds = new Rect(40, 36, _savedExpandedWidth, _savedExpandedHeight);

            Title = "WinSecurePC Firewall Widget";
            WindowStyle = WindowStyle.None;
            AllowsTransparency = false;
            Background = WidgetTheme.BrushWindowBg;
            Topmost = false;
            ShowInTaskbar = !startHiddenInSystemTray;

            // Full-size 256x256 full-bleed Taskbar icon (replaces tiny 16x16 first-frame BitmapImage decode)
            Icon = TrayShieldIconRenderer.CreateWindowTaskbarIconSource(ShieldVisualState.Enforcing);

            ApplyWindowChromeForCurrentMode();

            if (!_suppressOsTrayIcons)
            {
                ConnectOrStartEngine();
            }
            else
            {
                _lastSnapshot = new TelemetrySnapshot
                {
                    EngineMode = "STARTING",
                    WfpStatusDetail = "Initializing...",
                    FirewallProfiles = "All Profiles ON",
                    ActiveInterfaceName = "Ethernet",
                    ActiveInterfaceLinkSpeed = "1 Gbps",
                    ActiveFirewallProfile = "Private",
                    ActiveProfileFirewallOn = true,
                    DataRateRxText = "↓ 0 B/s",
                    DataRateTxText = "↑ 0 B/s",
                    DataSpeedSummary = "↓ 0 B/s   ↑ 0 B/s",
                    GeoIpBuiltUtc = DateTime.UtcNow.ToString("yyyy-MM-dd"),
                    GeoIpCountriesCount = 239,
                    Policy = new SecurityPolicyConfig()
                };
            }
            if (_suppressOsTrayIcons)
            {
                _lastSnapshot.PublicIp = "198.51.100.42";
                _lastSnapshot.PublicCountryCode = "US";
                _lastSnapshot.PublicCountryName = "United States";
                _lastSnapshot.PublicProviderOrg = "Tier-1 Carrier";
                _lastSnapshot.PublicIpTrustBadge = "VERIFIED (3/3 Quorum)";
                _lastSnapshot.PublicIpTrustDetail = "Consensus sources: Amazon AWS, Ipify Global, Cloudflare Anycast | Offline WSPGEO01 Canary Gate PASS";
            }
            BuildUserInterface();
            ForensicContextMenuBuilder.RegisterHost(this);
            ApplyAppFontScalingNow();
            ApplyColorBrightnessNow();
            InitSystemTray();
            ApplyWindowModeLayout(true, false);
            ApplySnapshotToUi();
            if (!_suppressOsTrayIcons)
            {
                RefreshUiFromBackend();
            }

            Loaded += delegate
            {
                if (_isCompactAuthWindowMode || (_mandatoryAuthOverlay != null && _mandatoryAuthOverlay.Visibility == Visibility.Visible && !_isBannerMode))
                {
                    SyncCompactAuthWindowMode(true);
                }
                else if (!_isHiddenInTray && !_isBannerMode && !_isFullScreen && !IsConsoleLockedAtAuthGate)
                {
                    _initialAutoWidthApplied = true;
                    AutoFitWindowWidthToDisplayedColumns(true);
                }
            };

            _uiTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher);
            _uiTimer.Interval = TimeSpan.FromMilliseconds(1500);
            _uiTimer.Tick += delegate { RefreshUiFromBackend(); };
            _uiTimer.Start();

            _bannerFlashTimer = new DispatcherTimer(DispatcherPriority.Render, Dispatcher);
            _bannerFlashTimer.Interval = TimeSpan.FromMilliseconds(220);
            _bannerFlashTimer.Tick += delegate { OnBannerFlashTick(); };

            StateChanged += delegate
            {
                if (!_suppressSizeTracking && !_isHiddenInTray && !_isBannerMode && WindowState == WindowState.Minimized)
                {
                    Dispatcher.BeginInvoke(new Action(MinimizeToAlwaysOnTopBanner));
                }
            };

            _windowSizeSaveTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher);
            _windowSizeSaveTimer.Interval = TimeSpan.FromMilliseconds(650);
            _windowSizeSaveTimer.Tick += delegate
            {
                _windowSizeSaveTimer.Stop();
                PersistExpandedWindowBoundsToUserSettings();
            };

            UserDisplaySettings.SettingsChanged += OnUserDisplaySettingsChanged;
            UserDisplaySettings.SurfaceColorsChanged += OnSurfaceColorsFastChanged;
            DomainInfrastructureResolver.Initialize(_baseDir);
            DomainInfrastructureResolver.InfrastructureCacheUpdated += OnDomainInfrastructureCacheUpdated;

            if (!_suppressOsTrayIcons)
            {
                _sessionCaptureServer = new SessionCaptureServer(CaptureFullDashboardPngThreadSafe);
                _sessionCaptureServer.Start();
            }

            SizeChanged += delegate
            {
                if (!_suppressSizeTracking && !_isHiddenInTray && !_isBannerMode && !_isCompactAuthWindowMode && !IsConsoleLockedAtAuthGate && !_isFullScreen && WindowState == WindowState.Normal)
                {
                    if (Width >= 860) _savedExpandedWidth = Width;
                    if (Height >= 520) _savedExpandedHeight = Height;
                    if (_windowSizeSaveTimer != null)
                    {
                        _windowSizeSaveTimer.Stop();
                        _windowSizeSaveTimer.Start();
                    }
                }
                RedrawAllSparklines();
            };

            LocationChanged += delegate
            {
                if (!_suppressSizeTracking && WindowState == WindowState.Normal && IsVisible)
                {
                    if (_isBannerMode)
                    {
                        _savedBannerLeft = Left;
                        _savedBannerTop = Top;
                        _hasSavedBannerPosition = true;
                    }
                    else if (!_isHiddenInTray && !_isFullScreen && !_isCompactAuthWindowMode && !IsConsoleLockedAtAuthGate)
                    {
                        _savedExpandedLeft = Left;
                        _savedExpandedTop = Top;
                        _hasSavedExpandedPosition = true;
                    }
                }
            };

            Closing += OnWindowClosing;
        }

        /// <summary>
        /// Dedicated fast-lane Named Pipe dispatch for operator-initiated clicks (AUTH_ADMIN, Ignore, Allow, Block, etc.).
        /// Bypasses lock (_backendSync) when WinSecurePCService is active so interactive buttons never wait behind
        /// queued background GET_SNAPSHOT, GET_LLM_BANNER_TELEMETRY, or GET_LLM_OVERVIEW polling threads.
        /// </summary>
        private IpcResponse SendPriorityBackendCommandOffLock(IpcRequest req, int timeoutMs)
        {
            if (req != null && string.IsNullOrEmpty(req.AccountSessionToken) && !string.IsNullOrEmpty(_activeAccountSessionToken))
            {
                req.AccountSessionToken = _activeAccountSessionToken;
            }
            int effectiveTimeout = timeoutMs > 250 ? timeoutMs : 3500;
            if (!_forceIsolatedLocalBackendForVerify && (_usingRemoteService || IsWindowsServiceInstalledOrStarting()))
            {
                IpcResponse fastResp = LocalIpcClient.TrySend(req, effectiveTimeout);
                if (fastResp != null)
                {
                    _usingRemoteService = true;
                    if (fastResp.Snapshot != null && !string.IsNullOrEmpty(fastResp.Snapshot.ServerVersion))
                    {
                        _remoteServiceVersion = fastResp.Snapshot.ServerVersion;
                    }
                    if (!fastResp.Ok &&
                        fastResp.Message != null &&
                        fastResp.Message.IndexOf("Unknown command", StringComparison.OrdinalIgnoreCase) >= 0 &&
                        req != null)
                    {
                        return SendBackendCommand(req);
                    }
                    return fastResp;
                }
            }
            return SendBackendCommand(req);
        }

        private bool TryAcquireOneTimeAdminTicketWorker(out string ticketOut, out string errorNoticeOut)
        {
            ticketOut = null;
            errorNoticeOut = null;

            if (AdminPrivilegeGuard.IsCurrentProcessElevated())
            {
                IpcResponse directAuth = SendPriorityBackendCommandOffLock(new IpcRequest { Command = "AUTH_ADMIN", BoolFlag = true }, 3000);
                if (directAuth != null && directAuth.Ok && !string.IsNullOrEmpty(directAuth.AdminTicket))
                {
                    ticketOut = directAuth.AdminTicket;
                    return true;
                }
            }

            if (System.Threading.Interlocked.CompareExchange(ref _uacPromptInFlight, 1, 0) != 0)
            {
                errorNoticeOut = "Administrator authorization is already in progress.";
                return false;
            }

            bool wasTopmost = false;
            bool restoreBannerTopmost = false;
            string uacTicket = null;
            string uacErr = null;
            try
            {
                Dispatcher.Invoke(new Action(delegate
                {
                    if (_isBannerMode)
                    {
                        wasTopmost = Topmost;
                        restoreBannerTopmost = true;
                        Topmost = false;
                    }
                }));

                bool requireSvcTicket = _usingRemoteService || IsWindowsServiceInstalledOrStarting();
                if (AdminPasswordDialog.TryAcquireTicketViaNativeWindowsUac(requireSvcTicket, out uacTicket, out uacErr) &&
                    !string.IsNullOrEmpty(uacTicket))
                {
                    _lastServiceReconnectProbeUtc = DateTime.MinValue;
                    ticketOut = uacTicket;
                    return true;
                }
            }
            finally
            {
                if (restoreBannerTopmost)
                {
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (_isBannerMode) Topmost = wasTopmost;
                    }));
                }
                System.Threading.Interlocked.Exchange(ref _uacPromptInFlight, 0);
            }

            errorNoticeOut = !string.IsNullOrEmpty(uacErr)
                ? (uacErr + " — view/log mode remains active.")
                : "Administrator UAC prompt cancelled — view/log mode remains active.";
            return false;
        }

        private bool EnsureAdminAuthorizedInteractive(string actionDescription)
        {
            if (AdminPrivilegeGuard.IsCurrentProcessElevated())
            {
                IpcResponse directAuth = SendPriorityBackendCommandOffLock(new IpcRequest { Command = "AUTH_ADMIN", BoolFlag = true }, 2500);
                if (directAuth != null && directAuth.Ok && !string.IsNullOrEmpty(directAuth.AdminTicket))
                {
                    _adminSessionTicket = directAuth.AdminTicket;
                    _adminTicketExpiresUtc = DateTime.UtcNow.AddSeconds(45);
                    return true;
                }
            }

            // Primary path: Official Windows 10/11 OS UAC prompt (consent.exe) — 1 single native PIN/Admin prompt,
            // works 100% offline, never touches LogonUser/SSPI account-lockout counters, and upgrades outdated services!
            bool wasTopmost = Topmost;
            string uacTicket;
            string uacErr;
            try
            {
                if (_isBannerMode) Topmost = false;
                bool requireSvcTicket = _usingRemoteService || IsWindowsServiceInstalledOrStarting();
                if (AdminPasswordDialog.TryAcquireTicketViaNativeWindowsUac(requireSvcTicket, out uacTicket, out uacErr) && !string.IsNullOrEmpty(uacTicket))
                {
                    _lastServiceReconnectProbeUtc = DateTime.MinValue;
                    _adminSessionTicket = uacTicket;
                    _adminTicketExpiresUtc = DateTime.UtcNow.AddSeconds(45);
                    return true;
                }
            }
            finally
            {
                if (_isBannerMode) Topmost = wasTopmost;
            }

            SetFooterNotice(!string.IsNullOrEmpty(uacErr)
                ? (uacErr + " — view/log mode remains active.")
                : "Administrator UAC prompt cancelled — view/log mode remains active.");
            return false;
        }

        private void SendMutatingCommandWithAdminPrompt(string actionDescription, IpcRequest req, Action<IpcResponse> onCompleted, Action onCancelled)
        {
            _adminSessionTicket = null;
            _adminTicketExpiresUtc = DateTime.MinValue;
            IpcRequest reqCopy = req != null ? req.Clone() : new IpcRequest();

            System.Threading.ThreadPool.QueueUserWorkItem(delegate
            {
                string oneTimeTicket;
                string authErrNotice;
                if (!TryAcquireOneTimeAdminTicketWorker(out oneTimeTicket, out authErrNotice))
                {
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (_forceExit) return;
                        if (!string.IsNullOrEmpty(authErrNotice)) SetFooterNotice(authErrNotice);
                        if (onCancelled != null) onCancelled();
                    }));
                    return;
                }

                IpcResponse resp = null;
                try
                {
                    reqCopy.AdminTicket = oneTimeTicket;
                    resp = SendPriorityBackendCommandOffLock(reqCopy, 4500);
                    if (resp != null && resp.AuthRequired)
                    {
                        string retryTicket;
                        string retryErrNotice;
                        if (TryAcquireOneTimeAdminTicketWorker(out retryTicket, out retryErrNotice))
                        {
                            reqCopy.AdminTicket = retryTicket;
                            resp = SendPriorityBackendCommandOffLock(reqCopy, 4500);
                        }
                        else
                        {
                            Dispatcher.BeginInvoke(new Action(delegate
                            {
                                if (_forceExit) return;
                                if (!string.IsNullOrEmpty(retryErrNotice)) SetFooterNotice(retryErrNotice);
                                if (onCancelled != null) onCancelled();
                            }));
                            return;
                        }
                    }
                }
                catch (Exception ex)
                {
                    resp = new IpcResponse { Ok = false, Message = ex.Message };
                }

                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_forceExit) return;
                    if (onCompleted != null) onCompleted(resp);
                }));
            });
        }

        private void SendBatchMutatingCommandsWithSingleAdminPrompt(
            string batchActionDescription,
            IList<IpcRequest> requests,
            Action<IpcResponse, int> onBatchCompleted)
        {
            if (requests == null || requests.Count == 0) return;
            if (requests.Count == 1)
            {
                SendMutatingCommandWithAdminPrompt(
                    batchActionDescription,
                    requests[0],
                    delegate(IpcResponse singleResp)
                    {
                        if (onBatchCompleted != null) onBatchCompleted(singleResp, (singleResp != null && singleResp.Ok) ? 1 : 0);
                    },
                    null);
                return;
            }

            _adminSessionTicket = null;
            _adminTicketExpiresUtc = DateTime.MinValue;
            List<IpcRequest> copies = new List<IpcRequest>(Math.Min(requests.Count, 500));
            for (int i = 0; i < requests.Count && copies.Count < 500; i++)
            {
                if (requests[i] != null) copies.Add(requests[i].Clone());
            }

            System.Threading.ThreadPool.QueueUserWorkItem(delegate
            {
                string batchTicket;
                string authErrNotice;
                if (!TryAcquireOneTimeAdminTicketWorker(out batchTicket, out authErrNotice))
                {
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (_forceExit) return;
                        if (!string.IsNullOrEmpty(authErrNotice)) SetFooterNotice(authErrNotice);
                    }));
                    return;
                }

                IpcResponse lastResp = null;
                string firstErrorMsg = null;
                int okCount = 0;
                for (int i = 0; i < copies.Count; i++)
                {
                    try
                    {
                        copies[i].AdminTicket = batchTicket;
                        IpcResponse r = SendPriorityBackendCommandOffLock(copies[i], 4500);
                        if (r != null && r.AuthRequired)
                        {
                            string retryTicket;
                            string retryErr;
                            if (!TryAcquireOneTimeAdminTicketWorker(out retryTicket, out retryErr))
                            {
                                break;
                            }
                            batchTicket = retryTicket;
                            copies[i].AdminTicket = batchTicket;
                            r = SendPriorityBackendCommandOffLock(copies[i], 4500);
                        }
                        if (r != null)
                        {
                            lastResp = r;
                            if (r.Ok)
                            {
                                okCount++;
                            }
                            else if (string.IsNullOrEmpty(firstErrorMsg) && !string.IsNullOrEmpty(r.Message))
                            {
                                firstErrorMsg = r.Message;
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        if (string.IsNullOrEmpty(firstErrorMsg)) firstErrorMsg = ex.Message;
                        lastResp = new IpcResponse { Ok = false, Message = ex.Message };
                    }
                }
                if (lastResp != null && okCount < copies.Count && !string.IsNullOrEmpty(firstErrorMsg))
                {
                    lastResp.ExtraMeta = firstErrorMsg;
                }

                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_forceExit) return;
                    if (onBatchCompleted != null) onBatchCompleted(lastResp, okCount);
                }));
            });
        }

        private void ConnectOrStartEngine()
        {
            _lastSnapshot = new TelemetrySnapshot
            {
                EngineMode = "STARTING",
                WfpStatusDetail = "Starting WinSecurePC telemetry & firewall engine...",
                FirewallProfiles = "All Profiles ON",
                ActiveInterfaceName = "Detecting...",
                ActiveInterfaceLinkSpeed = "—",
                ActiveFirewallProfile = "Public",
                ActiveProfileFirewallOn = true,
                DataRateRxText = "↓ 0 B/s",
                DataRateTxText = "↑ 0 B/s",
                DataSpeedSummary = "↓ 0 B/s   ↑ 0 B/s",
                GeoIpBuiltUtc = DateTime.UtcNow.ToString("yyyy-MM-dd"),
                GeoIpCountriesCount = 239,
                Policy = new SecurityPolicyConfig()
            };

            System.Threading.ThreadPool.QueueUserWorkItem(delegate
            {
                TelemetrySnapshot initialSnap = null;
                ActiveAccountContextDto initialCtx = null;
                lock (_backendSync)
                {
                    bool svcInstalled = IsWindowsServiceInstalledOrStarting();
                    int maxAttempts = svcInstalled ? 12 : 2;
                    for (int attempt = 0; attempt < maxAttempts; attempt++)
                    {
                        IpcResponse probe = LocalIpcClient.TrySend(new IpcRequest { Command = "GET_SNAPSHOT", AccountSessionToken = _activeAccountSessionToken }, 450);
                        if (probe != null && probe.Ok && probe.Snapshot != null)
                        {
                            _usingRemoteService = true;
                            initialSnap = probe.Snapshot;
                            initialCtx = probe.ActiveAccountContext;
                            break;
                        }
                        if (attempt + 1 < maxAttempts && probe == null)
                        {
                            System.Threading.Thread.Sleep(400);
                        }
                        else
                        {
                            break;
                        }
                    }

                    if (!_usingRemoteService)
                    {
                        _localEngine = new ConnectionTrackerEngine(_baseDir);
                        _localEngine.Start();
                        bool redactLocal = _localEngine.AuthorizationEngine != null &&
                                           _localEngine.AuthorizationEngine.ShouldRedactPreAuthSnapshot(_activeAccountSessionToken);
                        initialSnap = redactLocal ? _localEngine.GetPreAuthRedactedSnapshot() : _localEngine.GetSnapshot();
                        if (_localEngine.AuthorizationEngine != null)
                        {
                            initialCtx = _localEngine.AuthorizationEngine.GetActiveAccountContext(_activeAccountSessionToken);
                        }
                    }
                }

                if (initialSnap != null)
                {
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (_uiTimer != null && _uiTimer.IsEnabled)
                        {
                            _lastSnapshot = initialSnap;
                            if (initialCtx != null)
                            {
                                ApplyActiveAccountContextToUi(initialCtx);
                            }
                            ApplySnapshotToUi();
                            if (_isCompactAuthWindowMode || IsConsoleLockedAtAuthGate)
                            {
                                SyncCompactAuthWindowMode(true);
                            }
                            else if (!_initialAutoWidthApplied && !_isHiddenInTray && !_isBannerMode && !_isFullScreen)
                            {
                                _initialAutoWidthApplied = true;
                                AutoFitWindowWidthToDisplayedColumns(true);
                            }
                        }
                    }));
                }
            });
        }

        private static bool IsWindowsServiceInstalledOrStarting()
        {
            try
            {
                using (ServiceController sc = new ServiceController(AppConstants.ServiceName))
                {
                    ServiceControllerStatus st = sc.Status;
                    return st == ServiceControllerStatus.Running || st == ServiceControllerStatus.StartPending;
                }
            }
            catch
            {
                return false;
            }
        }

        private IpcResponse SendBackendCommand(IpcRequest req)
        {
            if (req != null && string.IsNullOrEmpty(req.AccountSessionToken) && !string.IsNullOrEmpty(_activeAccountSessionToken))
            {
                req.AccountSessionToken = _activeAccountSessionToken;
            }
            lock (_backendSync)
            {
                if (!_forceIsolatedLocalBackendForVerify && !_usingRemoteService && (DateTime.UtcNow - _lastServiceReconnectProbeUtc).TotalSeconds >= 4.0)
                {
                    _lastServiceReconnectProbeUtc = DateTime.UtcNow;
                    IpcResponse svcProbe = LocalIpcClient.TrySend(new IpcRequest { Command = "GET_SNAPSHOT" }, 250);
                    if (svcProbe != null && svcProbe.Ok && svcProbe.Snapshot != null)
                    {
                        _usingRemoteService = true;
                        _remoteServiceVersion = svcProbe.Snapshot.ServerVersion ?? "";
                        if (!string.Equals(_remoteServiceVersion, AppConstants.Version, StringComparison.Ordinal) &&
                            svcProbe.Snapshot.LlmStatus == null)
                        {
                            svcProbe.Snapshot.LlmStatus = EnsureLocalLlmRollingFallback().GetStatusSummary();
                        }
                        if (_localEngine != null)
                        {
                            try { _localEngine.Dispose(); } catch { }
                            _localEngine = null;
                        }
                        try
                        {
                            LocalIpcClient.TrySend(new IpcRequest
                            {
                                Command = "LOG_CLIENT_DIAGNOSTIC",
                                Key = "INFO",
                                Value = "ipc-client",
                                Extra = "Desktop console reconnected to WinSecurePCService named pipe (v" + _remoteServiceVersion + ")."
                            }, 350);
                        }
                        catch { }
                        if (req != null && req.Command == "GET_SNAPSHOT")
                        {
                            return svcProbe;
                        }
                    }
                }

                if (_usingRemoteService)
                {
                    // Rolling-upgrade resilience: if running WinSecurePCService in RAM is pre-1.6.0, execute v1.6.0
                    // deterministic OS/catalog process forensics locally so shared-host svchost fixes & catalog checks apply immediately.
                    if (req != null &&
                        req.Command == "INVESTIGATE_PROCESS" &&
                        !string.IsNullOrEmpty(_remoteServiceVersion) &&
                        !string.Equals(_remoteServiceVersion, AppConstants.Version, StringComparison.Ordinal))
                    {
                        ProcessForensicReport localForensic = ProcessForensicsAnalyzer.Analyze(
                            req.Minutes,
                            req.Key,
                            req.Value,
                            null,
                            _baseDir,
                            _lastSnapshot);
                        return new IpcResponse
                        {
                            Ok = true,
                            ForensicReport = localForensic,
                            Message = "Forensic investigation completed for " + (localForensic != null ? localForensic.ProcessName : "process")
                        };
                    }

                    int ipcTimeoutMs = 4000;
                    if (req != null && !string.IsNullOrEmpty(req.Command))
                    {
                        switch (req.Command)
                        {
                            case "QUERY_FORENSIC_HEATMAPS":
                            case "QUERY_FORENSIC_TRANSFERS":
                            case "SEARCH_HISTORY":
                            case "INVESTIGATE_PROCESS":
                            case "GENERATE_FORENSIC_REPORT":
                            case "GET_THREAT_VAULT_OVERVIEW":
                            case "SCAN_GGUF_MODEL":
                                ipcTimeoutMs = 12000;
                                break;
                        }
                    }

                    IpcResponse r = LocalIpcClient.TrySend(req, ipcTimeoutMs);
                    if (r != null)
                    {
                        if (r.Snapshot != null)
                        {
                            _remoteServiceVersion = r.Snapshot.ServerVersion ?? _remoteServiceVersion;
                            if (!string.Equals(_remoteServiceVersion, AppConstants.Version, StringComparison.Ordinal) &&
                                r.Snapshot.LlmStatus == null)
                            {
                                r.Snapshot.LlmStatus = EnsureLocalLlmRollingFallback().GetStatusSummary();
                            }
                        }

                        // Rolling-upgrade resilience: if WinSecurePCService is still running a pre-1.6.0 binary prior to service restart/reboot,
                        // seamlessly serve v1.5/v1.6 commands locally and delegate firewall lockdown/overrides cleanly!
                        if (!r.Ok && r.Message != null && r.Message.IndexOf("Unknown command", StringComparison.OrdinalIgnoreCase) >= 0 && req != null)
                        {
                            IpcResponse v16Fallback = TryHandleLocalV16RollingUpgradeCommand(req);
                            if (v16Fallback != null)
                            {
                                return v16Fallback;
                            }
                            if (req.Command == "QUERY_FORENSIC_TRANSFERS")
                            {
                                EnsureLocalRollingUpgradeFallback();
                                _localNetFallback.SampleNow();
                                ForensicTransferQueryReport fbRep = _localForensicFallback.QueryHistory(
                                    req.StartIso,
                                    req.EndIso,
                                    req.Key,
                                    req.Minutes > 0 ? req.Minutes : 1500,
                                    _localNetFallback.GetLatestSummary(),
                                    req.ServiceFilter);
                                return new IpcResponse
                                {
                                    Ok = true,
                                    ForensicTransferReport = fbRep,
                                    Message = fbRep != null ? fbRep.QueryWindowSummary : "Forensic transfer query complete"
                                };
                            }
                            if (req.Command == "QUERY_FORENSIC_HEATMAPS")
                            {
                                EnsureLocalRollingUpgradeFallback();
                                _localNetFallback.SampleNow();
                                ForensicTransferQueryReport fbTr = _localForensicFallback.QueryHistory(
                                    req.StartIso,
                                    req.EndIso,
                                    req.Key,
                                    50000,
                                    _localNetFallback.GetLatestSummary(),
                                    "ALL");
                                ForensicHeatmapReport fbHm = ForensicHeatmapEngine.BuildFromRecords(
                                    fbTr,
                                    _lastSnapshot != null ? _lastSnapshot.ActiveConnections : null,
                                    _lastSnapshot != null ? _lastSnapshot.RecentBlockedEvents : null,
                                    null,
                                    _lastSnapshot != null ? _lastSnapshot.Policy : null,
                                    req.BoolFlag);
                                return new IpcResponse
                                {
                                    Ok = true,
                                    ForensicHeatmapReport = fbHm,
                                    Message = fbHm != null ? fbHm.WindowSummary : "Forensic heatmaps ready"
                                };
                            }
                            if (req.Command == "SET_EMERGENCY_LOCKDOWN")
                            {
                                _localLockdownOverrideActive = req.BoolFlag;
                                _localLockdownOverrideSinceUtcIso = req.BoolFlag ? DateTime.UtcNow.ToString("o") : null;
                                TelemetrySnapshot snapNow = _lastSnapshot;
                                if (snapNow != null)
                                {
                                    snapNow.EmergencyLockdownActive = _localLockdownOverrideActive;
                                    snapNow.EmergencyLockdownSinceUtcIso = _localLockdownOverrideSinceUtcIso;
                                }
                                return new IpcResponse
                                {
                                    Ok = true,
                                    NeedsElevation = true,
                                    Snapshot = snapNow,
                                    Message = "Elevating to synchronize Emergency Firewall Lockdown & upgrade WinSecurePCService..."
                                };
                            }
                        }
                        return r;
                    }

                    // Before assuming WinSecurePCService died and spinning up a duplicate in-process _localEngine
                    // (which bloats UI RAM and breaks remote AccountSessionTokens), verify whether the service pipe is still alive!
                    string failedCmd = req != null ? (req.Command ?? "?") : "?";
                    if (!string.Equals(failedCmd, "GET_SNAPSHOT", StringComparison.Ordinal))
                    {
                        IpcResponse aliveProbe = LocalIpcClient.TrySend(new IpcRequest { Command = "GET_SNAPSHOT" }, 1200);
                        if (aliveProbe != null)
                        {
                            return new IpcResponse
                            {
                                Ok = false,
                                Message = string.Format("Command '{0}' timed out while WinSecurePCService remained active; narrow the query window and retry.", failedCmd)
                            };
                        }
                    }
                    else if (IsWindowsServiceInstalledOrStarting())
                    {
                        IpcResponse retrySnap = LocalIpcClient.TrySend(new IpcRequest { Command = "GET_SNAPSHOT" }, 1200);
                        if (retrySnap != null)
                        {
                            return retrySnap;
                        }
                    }

                    _usingRemoteService = false;
                    string ipcFailMsg = string.Format("Lost Named Pipe connection to WinSecurePCService during '{0}' — falling back to local monitor.",
                        failedCmd);
                    EventLogStore.AppendFallbackAppDiagnosticLine(_baseDir, "ERROR", "ipc-client", ipcFailMsg);
                    if (_localEngine == null)
                    {
                        _localEngine = new ConnectionTrackerEngine(_baseDir);
                        _localEngine.Start();
                    }
                }

                if (_localEngine == null)
                {
                    _localEngine = new ConnectionTrackerEngine(_baseDir);
                    _localEngine.Start();
                }

                string fbSid, fbWinName;
                AdminPrivilegeGuard.TryGetCurrentWindowsUserSidAndName(out fbSid, out fbWinName);
                return LocalIpcServer.ExecuteCommand(_localEngine, req, true, false, fbSid, fbWinName);
            }
        }

        private void SendBackendCommandAsync(IpcRequest req, Action<IpcResponse> onCompleted)
        {
            System.Threading.ThreadPool.QueueUserWorkItem(delegate
            {
                IpcResponse resp = null;
                try
                {
                    resp = SendBackendCommand(req);
                }
                catch (Exception ex)
                {
                    resp = new IpcResponse { Ok = false, Message = ex.Message };
                }

                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_forceExit) return;
                    if (onCompleted != null) onCompleted(resp);
                }));
            });
        }

        private bool IsInsideInteractiveButton(DependencyObject source)
        {
            DependencyObject cur = source;
            while (cur != null)
            {
                if (cur is Button || cur is TextBox || cur is PasswordBox || cur is CheckBox || ReferenceEquals(cur, _tacticalSubToolbar))
                {
                    return true;
                }
                if (cur is Visual || cur is System.Windows.Media.Media3D.Visual3D)
                {
                    cur = VisualTreeHelper.GetParent(cur);
                }
                else
                {
                    cur = LogicalTreeHelper.GetParent(cur);
                }
            }
            return false;
        }

        public Border OuterWindowBorder { get { return _outerBorder; } }

        private void BuildUserInterface()
        {
            _outerBorder = new Border
            {
                Background = WidgetTheme.BrushWindowBg,
                BorderBrush = WidgetTheme.BrushRoyalPurpleOutline,
                BorderThickness = new Thickness(2.2),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(0)
            };

            Grid master = new Grid();
            _bannerRoot = BuildMovableAlwaysOnTopBannerUi();
            _expandedRoot = BuildExpandedWidgetUi();

            master.Children.Add(_bannerRoot);
            master.Children.Add(_expandedRoot);
            _outerBorder.Child = master;
            Content = _outerBorder;
        }

        private Grid BuildMovableAlwaysOnTopBannerUi()
        {
            Grid root = new Grid
            {
                Margin = new Thickness(10, 4, 8, 4),
                Background = Brushes.Transparent,
                VerticalAlignment = VerticalAlignment.Center,
                ToolTip = "Drag to move · Double-click to restore full window"
            };

            root.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (IsInsideInteractiveButton(e.OriginalSource as DependencyObject))
                {
                    _bannerDragPending = false;
                    _bannerPendingClickTab = -1;
                    return;
                }
                if (e.ClickCount >= 2)
                {
                    _bannerDragPending = false;
                    _bannerPendingClickTab = -1;
                    e.Handled = true;
                    ExpandToMainWindow();
                    return;
                }
                if (e.ClickCount == 1)
                {
                    _bannerDragPending = true;
                    _bannerPendingClickTab = ResolveBannerPillTabFromSource(e.OriginalSource as DependencyObject);
                    try { _bannerDragStartScreenPt = PointToScreen(e.GetPosition(this)); } catch { _bannerDragPending = false; _bannerPendingClickTab = -1; }
                }
            };
            root.MouseMove += delegate(object s, MouseEventArgs e)
            {
                if (!_bannerDragPending) return;
                if (e.LeftButton != MouseButtonState.Pressed)
                {
                    _bannerDragPending = false;
                    _bannerPendingClickTab = -1;
                    return;
                }
                try
                {
                    Point curPt = PointToScreen(e.GetPosition(this));
                    if (Math.Abs(curPt.X - _bannerDragStartScreenPt.X) >= 4.0 ||
                        Math.Abs(curPt.Y - _bannerDragStartScreenPt.Y) >= 4.0)
                    {
                        _bannerDragPending = false;
                        _bannerPendingClickTab = -1;
                        DragMove();
                    }
                }
                catch
                {
                    _bannerDragPending = false;
                    _bannerPendingClickTab = -1;
                }
            };
            root.MouseLeftButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                bool wasClick = _bannerDragPending;
                int targetTab = _bannerPendingClickTab;
                _bannerDragPending = false;
                _bannerPendingClickTab = -1;
                if (wasClick && (targetTab >= 0 || IsConsoleLockedAtAuthGate))
                {
                    e.Handled = true;
                    ExpandToMainWindow();
                    if (!IsConsoleLockedAtAuthGate && targetTab >= 0)
                    {
                        DrillDownFromKpiCard(targetTab, targetTab == 2 ? "MONITOR" : "ALL");
                    }
                }
            };

            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 0: Shield Logo
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 1: FW:
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 2: Live (Green)
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 3: LAN (Grey)
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 4: Blocked (Red)
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 5: Logged (Yellow)
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 6: X (send to System Tray only)

            _lastBannerShieldBrush = WidgetTheme.BrushEmerald;
            _bannerShieldHost = new ContentControl
            {
                Width = 20,
                Height = 20,
                Margin = new Thickness(0, 0, 9, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Content = TrayShieldIconRenderer.CreateVectorShieldGraphic(20, _lastBannerShieldBrush)
            };
            Grid.SetColumn(_bannerShieldHost, 0);
            root.Children.Add(_bannerShieldHost);

            _bannerFwVal = WidgetTheme.MakeSingleLineText("PRIVATE", 11.4, FontWeights.Bold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            _bannerFwVal.Margin = new Thickness(0, 0, 10, 0);
            Grid.SetColumn(_bannerFwVal, 1);
            root.Children.Add(_bannerFwVal);

            _bannerActiveVal = WidgetTheme.MakeSingleLineText("0", 12.0, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            _bannerLivePill = new Border
            {
                Background = Brushes.Transparent,
                BorderBrush = Brushes.Transparent,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 1.5, 6, 1.5),
                Margin = new Thickness(0, 0, 4, 0),
                Cursor = Cursors.Hand,
                ToolTip = "Live Connections (click to open · drag to move)",
                VerticalAlignment = VerticalAlignment.Center,
                Child = _bannerActiveVal
            };
            Grid.SetColumn(_bannerLivePill, 2);
            root.Children.Add(_bannerLivePill);

            _bannerLanVal = WidgetTheme.MakeSingleLineText("0", 12.0, FontWeights.Bold, WidgetTheme.BrushSlateGrey, WidgetTheme.FontMono);
            _bannerLanPill = new Border
            {
                Background = Brushes.Transparent,
                BorderBrush = Brushes.Transparent,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 1.5, 6, 1.5),
                Margin = new Thickness(0, 0, 4, 0),
                Cursor = Cursors.Hand,
                ToolTip = "Local Network / LAN (click to open · drag to move)",
                VerticalAlignment = VerticalAlignment.Center,
                Child = _bannerLanVal
            };
            Grid.SetColumn(_bannerLanPill, 3);
            root.Children.Add(_bannerLanPill);

            _bannerOutBlockVal = WidgetTheme.MakeSingleLineText("0", 12.0, FontWeights.Bold, WidgetTheme.BrushCrimsonBright, WidgetTheme.FontMono);
            _bannerOutBlockPill = new Border
            {
                Background = Brushes.Transparent,
                BorderBrush = Brushes.Transparent,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 1.5, 6, 1.5),
                Margin = new Thickness(0, 0, 4, 0),
                Cursor = Cursors.Hand,
                ToolTip = "Blocked Traffic (click to open · flashes on new blocks)",
                VerticalAlignment = VerticalAlignment.Center,
                Child = _bannerOutBlockVal
            };
            Grid.SetColumn(_bannerOutBlockPill, 4);
            root.Children.Add(_bannerOutBlockPill);

            _bannerLoggedVal = WidgetTheme.MakeSingleLineText("0", 12.0, FontWeights.Bold, WidgetTheme.BrushAmberBright, WidgetTheme.FontMono);
            _bannerLoggedPill = new Border
            {
                Background = Brushes.Transparent,
                BorderBrush = Brushes.Transparent,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 1.5, 6, 1.5),
                Margin = new Thickness(0, 0, 8, 0),
                Cursor = Cursors.Hand,
                ToolTip = "Logged Flows (click to open · drag to move)",
                VerticalAlignment = VerticalAlignment.Center,
                Child = _bannerLoggedVal
            };
            Grid.SetColumn(_bannerLoggedPill, 5);
            root.Children.Add(_bannerLoggedPill);

            Button closeBannerBtn = WidgetTheme.MakeTacticalButton("X", WidgetTheme.BrushCrimson, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            closeBannerBtn.MinHeight = 24;
            closeBannerBtn.ToolTip = "Close to System Tray";
            closeBannerBtn.Click += delegate { HideToSystemTray(); };
            Grid.SetColumn(closeBannerBtn, 6);
            root.Children.Add(closeBannerBtn);

            return root;
        }

        private int ResolveBannerPillTabFromSource(DependencyObject source)
        {
            DependencyObject cur = source;
            while (cur != null)
            {
                if (ReferenceEquals(cur, _bannerLivePill)) return 0;
                if (ReferenceEquals(cur, _bannerLanPill)) return 7;
                if (ReferenceEquals(cur, _bannerOutBlockPill)) return 1;
                if (ReferenceEquals(cur, _bannerLoggedPill)) return 2;
                cur = VisualTreeHelper.GetParent(cur);
            }
            return -1;
        }

        private Grid BuildExpandedWidgetUi()
        {
            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 0: Top Red Emergency Network Lockdown Alert Banner (Collapsed unless engaged)
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 1: Top Status, Bandwidth, Total Data Button & Clickable Connection Pills
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 2: Top Page Navigation Tabs + Inline Quick Block & Filter + 3D STOP Sign
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // 3: Active Workspace Content
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 4: Footer
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 5: Very Bottom WARMACHINE LLM & System Resource Telemetry Bar (Hidden unless Activate LLM is ON)

            // --- ROW 0: EMERGENCY NETWORK LOCKDOWN BANNER (Very Top of Window) ---
            LinearGradientBrush lockdownGrad = new LinearGradientBrush(
                Color.FromRgb(153, 27, 27),
                Color.FromRgb(107, 15, 21),
                new Point(0, 0),
                new Point(1, 0));
            lockdownGrad.Freeze();

            _emergencyLockdownBanner = new Border
            {
                Background = lockdownGrad,
                BorderBrush = new SolidColorBrush(Color.FromRgb(248, 113, 113)),
                BorderThickness = new Thickness(0, 0, 0, 1.5),
                CornerRadius = new CornerRadius(9, 9, 0, 0),
                Padding = new Thickness(14, 7, 14, 7),
                Visibility = Visibility.Collapsed
            };
            _emergencyLockdownBanner.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (IsInsideInteractiveButton(e.OriginalSource as DependencyObject)) return;
                OnDragSurfaceMouseDown(s, e);
            };
            Grid lockdownGrid = new Grid();
            lockdownGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            lockdownGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            lockdownGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            Grid miniStopOct = new Grid
            {
                Width = 22,
                Height = 22,
                Margin = new Thickness(0, 0, 10, 0),
                VerticalAlignment = VerticalAlignment.Center
            };
            Polygon miniOctShape = new Polygon
            {
                Points = new PointCollection
                {
                    new Point(6.5, 1.0), new Point(15.5, 1.0),
                    new Point(21.0, 6.5), new Point(21.0, 15.5),
                    new Point(15.5, 21.0), new Point(6.5, 21.0),
                    new Point(1.0, 15.5), new Point(1.0, 6.5)
                },
                Fill = new SolidColorBrush(Color.FromRgb(239, 68, 68)),
                Stroke = WidgetTheme.BrushSoftWhite,
                StrokeThickness = 1.6
            };
            miniStopOct.Children.Add(miniOctShape);
            TextBlock miniStopBang = WidgetTheme.MakeSingleLineText("!", 12.0, FontWeights.ExtraBold, WidgetTheme.BrushSoftWhite, WidgetTheme.FontUi);
            miniStopBang.HorizontalAlignment = HorizontalAlignment.Center;
            miniStopBang.VerticalAlignment = VerticalAlignment.Center;
            miniStopOct.Children.Add(miniStopBang);
            Grid.SetColumn(miniStopOct, 0);
            lockdownGrid.Children.Add(miniStopOct);

            _emergencyLockdownBannerText = WidgetTheme.MakeSingleLineText(
                "EMERGENCY NETWORK LOCKDOWN ACTIVE — ALL WINDOWS FIREWALL TRAFFIC & EXTERNAL CONNECTIONS STOPPED",
                12.0,
                FontWeights.ExtraBold,
                WidgetTheme.BrushSoftWhite,
                WidgetTheme.FontUi);
            _emergencyLockdownBannerText.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(_emergencyLockdownBannerText, 1);
            lockdownGrid.Children.Add(_emergencyLockdownBannerText);

            Button resumeFromBannerBtn = WidgetTheme.MakeTacticalButton(
                "▶ RESUME NORMAL TRAFFIC",
                WidgetTheme.BrushSoftWhite,
                new SolidColorBrush(Color.FromRgb(5, 150, 105)),
                new SolidColorBrush(Color.FromRgb(110, 231, 183)),
                new Thickness(12, 4, 12, 4));
            resumeFromBannerBtn.MinHeight = 27;
            resumeFromBannerBtn.Margin = new Thickness(12, 0, 0, 0);
            resumeFromBannerBtn.ToolTip = "Lift Emergency Network Lockdown and restore normal Windows Firewall & Kernel WFP rules";
            resumeFromBannerBtn.Click += delegate { RequestToggleEmergencyLockdown(false); };
            Grid.SetColumn(resumeFromBannerBtn, 2);
            lockdownGrid.Children.Add(resumeFromBannerBtn);

            _emergencyLockdownBanner.Child = lockdownGrid;
            Grid.SetRow(_emergencyLockdownBanner, 0);
            root.Children.Add(_emergencyLockdownBanner);

            // --- ROW 1: TOP STATUS, BANDWIDTH, TOTAL DATA BUTTON & CLICKABLE CONNECTION STATUS PILLS ---
            _headerBorder = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, 0, 1),
                CornerRadius = new CornerRadius(10, 10, 0, 0),
                Padding = new Thickness(12, 8, 12, 8),
                MinHeight = 46
            };
            Border headerBorder = _headerBorder;
            headerBorder.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (IsInsideInteractiveButton(e.OriginalSource as DependencyObject))
                {
                    return;
                }
                if (e.ClickCount == 2)
                {
                    e.Handled = true;
                    ToggleFullScreenMode();
                    return;
                }
                OnDragSurfaceMouseDown(s, e);
            };

            Grid headerGrid = new Grid();
            _topHeaderGrid = headerGrid;
            _topHeaderColLeft = new ColumnDefinition { Width = GridLength.Auto };
            _topHeaderColCenter = new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) };
            _topHeaderColRight = new ColumnDefinition { Width = GridLength.Auto };
            headerGrid.ColumnDefinitions.Add(_topHeaderColLeft);   // 0: Left (Shield + Title + NIC + WAN + Data)
            headerGrid.ColumnDefinitions.Add(_topHeaderColCenter); // 1: Center-Aligned Quick Block (strictly between Data & Live)
            headerGrid.ColumnDefinitions.Add(_topHeaderColRight);  // 2: Right (Live + LAN + Blocked + Logged + Account + Ack + Window Controls)

            StackPanel leftBannerGroup = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };
            _topHeaderLeftGroup = leftBannerGroup;

            _expShieldHost = new ContentControl
            {
                Width = 25,
                Height = 25,
                Margin = new Thickness(0, 0, 8, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Content = TrayShieldIconRenderer.CreateVectorShieldGraphic(25, WidgetTheme.BrushEmerald)
            };

            StackPanel titleStack = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _topHeaderTitleStack = titleStack;
            titleStack.Children.Add(WidgetTheme.MakeSingleLineText("WINSECUREPC", 13.5, FontWeights.Bold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi));
            TextBlock subVer = WidgetTheme.MakeSingleLineText(" v" + AppConstants.Version, 10.5, FontWeights.SemiBold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            titleStack.Children.Add(subVer);

            StackPanel brandRow = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };
            brandRow.Children.Add(_expShieldHost);
            brandRow.Children.Add(titleStack);

            _headerBrandAboutBtn = new Button
            {
                Cursor = Cursors.Hand,
                Content = brandRow,
                Background = Brushes.Transparent,
                BorderBrush = Brushes.Transparent,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(5, 2, 7, 2),
                Margin = new Thickness(0, 0, 8, 0),
                VerticalAlignment = VerticalAlignment.Center,
                ToolTip = "Open About WinSecurePC"
            };
            FrameworkElementFactory brandBdFactory = new FrameworkElementFactory(typeof(Border));
            brandBdFactory.Name = "BrandAboutBd";
            brandBdFactory.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            brandBdFactory.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            brandBdFactory.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            brandBdFactory.SetValue(Border.CornerRadiusProperty, new CornerRadius(5));
            brandBdFactory.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));
            FrameworkElementFactory brandCpFactory = new FrameworkElementFactory(typeof(ContentPresenter));
            brandCpFactory.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            brandBdFactory.AppendChild(brandCpFactory);
            ControlTemplate brandBtnTmpl = new ControlTemplate(typeof(Button));
            brandBtnTmpl.VisualTree = brandBdFactory;
            Trigger brandHover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            brandHover.Setters.Add(new Setter(Border.BorderBrushProperty, WidgetTheme.BrushEmerald, "BrandAboutBd"));
            brandHover.Setters.Add(new Setter(Border.BackgroundProperty, WidgetTheme.BrushCardAltBg, "BrandAboutBd"));
            brandBtnTmpl.Triggers.Add(brandHover);
            _headerBrandAboutBtn.Template = brandBtnTmpl;
            _headerBrandAboutBtn.Click += delegate
            {
                if (IsConsoleLockedAtAuthGate) return;
                SelectTab(6);
            };
            leftBannerGroup.Children.Add(_headerBrandAboutBtn);

            // Keep _expModeText/_expModeBadge initialized off-tree (removed from top banner per user request)
            _expModeText = WidgetTheme.MakeSingleLineText("ENFORCING", 10.4, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            _expModeBadge = new Border
            {
                Visibility = Visibility.Collapsed,
                Child = _expModeText
            };

            StackPanel telemetryStrip = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            Grid nicInner = new Grid { VerticalAlignment = VerticalAlignment.Center };
            nicInner.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            nicInner.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            nicInner.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            TextBlock nicTag = WidgetTheme.MakeSingleLineText("NIC ", 9.5, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            _expNicText = WidgetTheme.MakeSingleLineText("Detecting...", 10.5, FontWeights.SemiBold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontMono);
            TextBlock nicChevron = WidgetTheme.MakeSingleLineText("  ▾", 10.2, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            Grid.SetColumn(nicTag, 0);
            Grid.SetColumn(_expNicText, 1);
            Grid.SetColumn(nicChevron, 2);
            nicInner.Children.Add(nicTag);
            nicInner.Children.Add(_expNicText);
            nicInner.Children.Add(nicChevron);

            _expNicBtn = new Button
            {
                Cursor = Cursors.Hand,
                Content = nicInner,
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 3, 8, 3),
                Margin = new Thickness(0, 0, 6, 0),
                MaxWidth = 385,
                MinHeight = 27,
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalContentAlignment = HorizontalAlignment.Stretch
            };
            FrameworkElementFactory nicBdFactory = new FrameworkElementFactory(typeof(Border));
            nicBdFactory.Name = "NicBtnBd";
            nicBdFactory.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            nicBdFactory.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            nicBdFactory.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            nicBdFactory.SetValue(Border.CornerRadiusProperty, new CornerRadius(5));
            nicBdFactory.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));
            FrameworkElementFactory nicCpFactory = new FrameworkElementFactory(typeof(ContentPresenter));
            nicCpFactory.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            nicBdFactory.AppendChild(nicCpFactory);
            ControlTemplate nicBtnTmpl = new ControlTemplate(typeof(Button));
            nicBtnTmpl.VisualTree = nicBdFactory;
            Trigger nicHover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            nicHover.Setters.Add(new Setter(Border.BorderBrushProperty, WidgetTheme.BrushCyan, "NicBtnBd"));
            nicHover.Setters.Add(new Setter(Border.BackgroundProperty, WidgetTheme.BrushCardAltBg, "NicBtnBd"));
            nicBtnTmpl.Triggers.Add(nicHover);
            _expNicBtn.Template = nicBtnTmpl;
            _expNicBtn.Click += delegate { ToggleHeaderInterfacesDropdown(); };

            _expNicPill = new Border { Child = _expNicBtn };
            telemetryStrip.Children.Add(_expNicPill);

            // Public WAN IP & City/State GeoIP Pill (immediately right of Local NIC; protected by SupplyChainTrustGate quorum)
            Grid wanInner = new Grid { VerticalAlignment = VerticalAlignment.Center };
            wanInner.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            wanInner.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            TextBlock wanTag = WidgetTheme.MakeSingleLineText("WAN ", 9.5, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            _expWanText = WidgetTheme.MakeSingleLineText("Verifying...", 10.5, FontWeights.SemiBold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontMono);
            Grid.SetColumn(wanTag, 0);
            Grid.SetColumn(_expWanText, 1);
            wanInner.Children.Add(wanTag);
            wanInner.Children.Add(_expWanText);

            _expWanBtn = new Button
            {
                Cursor = Cursors.Hand,
                Content = wanInner,
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 3, 8, 3),
                Margin = new Thickness(0, 0, 6, 0),
                MaxWidth = 330,
                MinHeight = 27,
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                Template = nicBtnTmpl,
                ToolTip = "Public WAN IP & City/State GeoIP (Verified via Multi-Provider HTTPS Supply-Chain Quorum Gate) — click to re-verify"
            };
            _expWanBtn.Click += delegate { TriggerManualPublicIpReverify(); };
            _expWanPill = new Border { Child = _expWanBtn, HorizontalAlignment = HorizontalAlignment.Left };
            telemetryStrip.Children.Add(_expWanPill);

            // FW Mode/Status & Data Transfer Speeds pills initialized here for placement in bottom Status Footer Bar (left of CNSA 2.0 info)
            Grid profInner = new Grid { VerticalAlignment = VerticalAlignment.Center };
            profInner.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            profInner.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            TextBlock profTag = WidgetTheme.MakeSingleLineText("FW ", 9.5, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
            _expProfileText = WidgetTheme.MakeSingleLineText("Public · ON", 10.4, FontWeights.SemiBold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            Grid.SetColumn(profTag, 0);
            Grid.SetColumn(_expProfileText, 1);
            profInner.Children.Add(profTag);
            profInner.Children.Add(_expProfileText);
            _expProfileBadge = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(7, 2, 7, 2),
                Margin = new Thickness(10, 0, 0, 0),
                MinHeight = 21,
                VerticalAlignment = VerticalAlignment.Center,
                Child = profInner
            };

            StackPanel speedInner = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _expRxSpeedText = WidgetTheme.MakeSingleLineText("↓ 0 B/s", 10.4, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            _expRxSpeedText.Margin = new Thickness(0, 0, 7, 0);
            _expTxSpeedText = WidgetTheme.MakeSingleLineText("↑ 0 B/s", 10.4, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            speedInner.Children.Add(_expRxSpeedText);
            speedInner.Children.Add(_expTxSpeedText);
            _expSpeedPill = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(7, 2, 7, 2),
                Margin = new Thickness(6, 0, 0, 0),
                MinHeight = 21,
                VerticalAlignment = VerticalAlignment.Center,
                Child = speedInner
            };

            _expTotalDataBtn = WidgetTheme.MakeTopStatusPillButton(
                "Data",
                "0 B",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushBorderBright,
                WidgetTheme.BrushCyan,
                out _expTotalDataValText);
            _expTotalDataBtn.HorizontalAlignment = HorizontalAlignment.Left;
            _expTotalDataBtn.ToolTip = "Total data transferred on active connection — click to query Forensic Connection Speed & Data Transfer History";
            _expTotalDataBtn.Click += delegate { OpenForensicDataTransferHistory(); };
            telemetryStrip.Children.Add(_expTotalDataBtn);

            leftBannerGroup.Children.Add(telemetryStrip);
            Grid.SetColumn(leftBannerGroup, 0);
            headerGrid.Children.Add(leftBannerGroup);

            // Top Header Center Column (strictly centered between "Data" pill on left and "Live" pill on right)
            _tacticalSubToolbar = BuildTopHeaderQuickBlockBox();
            Grid.SetColumn(_tacticalSubToolbar, 1);
            headerGrid.Children.Add(_tacticalSubToolbar);

            // Clickable Connection Status Pill Buttons (same top row alongside Bandwidth)
            StackPanel statusPillsBar = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0)
            };

            _topLivePillBtn = WidgetTheme.MakeTopStatusPillButton(
                "Live",
                "0",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushBorderBright,
                WidgetTheme.BrushEmerald,
                12.6,
                out _topLivePillCount);
            _topLivePillBtn.Margin = new Thickness(0, 0, 6, 0);
            _topLivePillBtn.ToolTip = "Active allowed connections — click to open Live Connections";
            _topLivePillBtn.Click += delegate { DrillDownFromKpiCard(0, "ALL"); };
            statusPillsBar.Children.Add(_topLivePillBtn);

            _topLanPillBtn = WidgetTheme.MakeTopStatusPillButton(
                "LAN",
                "0",
                WidgetTheme.BrushSlateGreyBright,
                WidgetTheme.BrushSlateGrey,
                WidgetTheme.BrushSlateGreyDim,
                WidgetTheme.BrushSlateGreyBorder,
                WidgetTheme.BrushSlateGreyBright,
                12.6,
                out _topLanPillCount);
            _topLanPillBtn.Margin = new Thickness(0, 0, 6, 0);
            _topLanPillBtn.ToolTip = "Active Local Network & Virtual Switch peers — click to open Local Network";
            _topLanPillBtn.Click += delegate { DrillDownFromKpiCard(7, "ALL"); };
            statusPillsBar.Children.Add(_topLanPillBtn);

            _topBlockedPillBtn = WidgetTheme.MakeTopStatusPillButton(
                "Blocked",
                "0",
                WidgetTheme.BrushCrimsonBright,
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.BrushCrimsonDim,
                WidgetTheme.BrushCrimson,
                WidgetTheme.BrushCrimsonBright,
                12.6,
                out _topBlockedPillCount);
            _topBlockedPillBtn.Margin = new Thickness(0, 0, 6, 0);
            _topBlockedPillBtn.ToolTip = "Blocked firewall events (Outbound + Inbound) — click to open Blocked page";
            _topBlockedPillBtn.Click += delegate { DrillDownFromKpiCard(1, "ALL"); };
            statusPillsBar.Children.Add(_topBlockedPillBtn);

            _topLoggedPillBtn = WidgetTheme.MakeTopStatusPillButton(
                "Logged",
                "0",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushAmber,
                WidgetTheme.BrushAmberBright,
                12.6,
                out _topLoggedPillCount);
            _topLoggedPillBtn.Margin = new Thickness(0);
            _topLoggedPillBtn.ToolTip = "Medium-threat Non-US / Non-Territory / Non-FVEY logged flows — click to open Logging";
            _topLoggedPillBtn.Click += delegate { DrillDownFromKpiCard(2, "MONITOR"); };
            statusPillsBar.Children.Add(_topLoggedPillBtn);

            StackPanel rightBannerGroup = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Center
            };
            _topHeaderRightGroup = rightBannerGroup;
            rightBannerGroup.Children.Add(statusPillsBar);

            StackPanel headerActions = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            _hdrAccountBadgeBtn = WidgetTheme.MakeTacticalButton("👤 Super Admin", WidgetTheme.BrushCyan, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorderBright, new Thickness(9, 4, 9, 4));
            _hdrAccountBadgeBtn.MinHeight = 27;
            _hdrAccountBadgeBtn.Margin = new Thickness(0, 0, 6, 0);
            _hdrAccountBadgeBtn.ToolTip = "Active Subscription Account & Role — Left-click to Switch Account / Manage Password & MFA · Right-click to open Accounts & Access Console (Tier 2+)";
            _hdrAccountBadgeBtn.Click += delegate
            {
                if (IsConsoleLockedAtAuthGate) return;
                OpenAccountSignInDialog();
            };
            _hdrAccountBadgeBtn.MouseRightButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
                if (IsConsoleLockedAtAuthGate) return;
                if (_activeLicenseTierLevel >= 2 && (_activeAccountContext == null || _activeAccountContext.CanOpenAdminConsole))
                {
                    SelectTab(10);
                    if (_settingsWorkspace != null) _settingsWorkspace.SwitchSubPage(6);
                }
                else
                {
                    OpenAccountSignInDialog();
                }
            };
            headerActions.Children.Add(_hdrAccountBadgeBtn);

            _hdrAckAlertsBtn = WidgetTheme.MakeTacticalButton("✓ Ack Alerts", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 4, 10, 4));
            _hdrAckAlertsBtn.MinHeight = 27;
            _hdrAckAlertsBtn.Margin = new Thickness(0, 0, 8, 0);
            _hdrAckAlertsBtn.ToolTip = "Acknowledge unread blocked alerts across the console";
            _hdrAckAlertsBtn.Click += delegate { OnAckAlertsClicked(); };
            headerActions.Children.Add(_hdrAckAlertsBtn);

            Button minBtn = WidgetTheme.MakeTacticalButton("—", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(9, 4, 9, 4));
            minBtn.MinHeight = 27;
            minBtn.Margin = new Thickness(0, 0, 4, 0);
            minBtn.ToolTip = "Minimize to Always-on-Top movable banner";
            minBtn.Click += delegate { MinimizeToAlwaysOnTopBanner(); };

            _expFullScreenBtn = WidgetTheme.MakeTacticalButton("□", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(9, 4, 9, 4));
            _expFullScreenBtn.MinHeight = 27;
            _expFullScreenBtn.Margin = new Thickness(0, 0, 4, 0);
            _expFullScreenBtn.ToolTip = "Full Screen";
            _expFullScreenBtn.Click += delegate { ToggleFullScreenMode(); };

            Button closeBtn = WidgetTheme.MakeTacticalButton("X", WidgetTheme.BrushCrimson, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(9, 4, 9, 4));
            closeBtn.MinHeight = 27;
            closeBtn.ToolTip = "Close window to System Tray";
            closeBtn.Click += delegate { HideToSystemTray(); };

            headerActions.Children.Add(minBtn);
            headerActions.Children.Add(_expFullScreenBtn);
            headerActions.Children.Add(closeBtn);
            rightBannerGroup.Children.Add(headerActions);
            Grid.SetColumn(rightBannerGroup, 2);
            headerGrid.Children.Add(rightBannerGroup);

            WidgetTheme.SetExcludeFromAppFontScaling(headerBorder, true);
            headerBorder.Child = headerGrid;
            Grid.SetRow(headerBorder, 1);
            root.Children.Add(headerBorder);

            // --- ROW 2 (collapsed spacer; unified top row now sits inside Column 1 beside full-height Left Sidebar) ---
            Border unusedRow2 = new Border { Visibility = Visibility.Collapsed };
            Grid.SetRow(unusedRow2, 2);
            root.Children.Add(unusedRow2);

            // --- ROW 3: FULL-HEIGHT UNBOXED LEFT SIDEBAR + RIGHT WORKSPACE (UNIFIED TOP SUB-TAB / BLOCK-TRAFFIC BAR + UNBOXED PAGE CANVAS) ---
            Grid contentHost = new Grid { Margin = new Thickness(0) };
            _leftSidebarColDef = new ColumnDefinition { Width = GridLength.Auto, MinWidth = 170, MaxWidth = 285 };
            _workspaceMainColDef = new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) };
            contentHost.ColumnDefinitions.Add(_leftSidebarColDef);
            contentHost.ColumnDefinitions.Add(_workspaceMainColDef);
            _expContentHost = contentHost;

            // LEFT COLUMN: Full-height unboxed collapsible sidebar (open by default) starting directly under WINSECUREPC button; Admin, Settings & About pinned at bottom
            Border leftNavBorder = new Border
            {
                Background = Brushes.Transparent,
                BorderBrush = Brushes.Transparent,
                BorderThickness = new Thickness(0, 0, 1, 0),
                Padding = new Thickness(10, 8, 6, 10),
                Margin = new Thickness(0)
            };
            _mainNavBarBorder = leftNavBorder;
            SurfaceThemePalette.ApplyTabBannerStrip(leftNavBorder, "banner.main_tabs");

            Grid leftRailGrid = new Grid();
            leftRailGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            leftRailGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            leftRailGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            _leftSidebarCollapseBtn = WidgetTheme.MakeTacticalButton(
                "◀",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCardAltBg,
                WidgetTheme.BrushBorderBright,
                new Thickness(7, 2, 7, 2));
            _leftSidebarCollapseBtn.Background = WidgetTheme.BrushCardAltBg;
            _leftSidebarCollapseBtn.BorderBrush = WidgetTheme.BrushBorderBright;
            _leftSidebarCollapseBtn.BorderThickness = new Thickness(1);
            _leftSidebarCollapseBtn.MinHeight = 24;
            _leftSidebarCollapseBtn.MinWidth = 28;
            _leftSidebarCollapseBtn.FontSize = 11.4;
            _leftSidebarCollapseBtn.FontWeight = FontWeights.Bold;
            _leftSidebarCollapseBtn.HorizontalAlignment = HorizontalAlignment.Right;
            _leftSidebarCollapseBtn.Margin = new Thickness(0, 0, 2, 5);
            _leftSidebarCollapseBtn.ToolTip = "Collapse left navigation sidebar";
            WidgetTheme.SetExcludeFromAppFontScaling(_leftSidebarCollapseBtn, true);
            _leftSidebarCollapseBtn.Click += delegate
            {
                SetLeftSidebarCollapsed(!_isLeftSidebarCollapsed);
            };
            Grid.SetRow(_leftSidebarCollapseBtn, 0);
            leftRailGrid.Children.Add(_leftSidebarCollapseBtn);

            ScrollViewer tabScroll = new ScrollViewer
            {
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                VerticalAlignment = VerticalAlignment.Stretch
            };
            _leftSidebarTopScroll = tabScroll;

            WidgetTheme.SidebarThreeSectionPanel sectionsPanel = new WidgetTheme.SidebarThreeSectionPanel();
            _sidebarSectionsPanel = sectionsPanel;

            tabScroll.SizeChanged += delegate
            {
                if (_sidebarSectionsPanel != null && tabScroll.ViewportHeight > 0.0)
                {
                    _sidebarSectionsPanel.ViewportMinHeight = Math.Max(0.0, tabScroll.ViewportHeight);
                }
            };

            WidgetTheme.SidebarSectionStackPanel sec0Stack = new WidgetTheme.SidebarSectionStackPanel
            {
                Orientation = Orientation.Vertical,
                VerticalAlignment = VerticalAlignment.Stretch
            };
            WidgetTheme.SidebarSectionStackPanel sec1Stack = new WidgetTheme.SidebarSectionStackPanel
            {
                Orientation = Orientation.Vertical,
                VerticalAlignment = VerticalAlignment.Stretch
            };
            WidgetTheme.SidebarSectionStackPanel bottomMainTabStrip = new WidgetTheme.SidebarSectionStackPanel
            {
                Orientation = Orientation.Vertical,
                VerticalAlignment = VerticalAlignment.Stretch
            };
            _sidebarSectionStacks[0] = sec0Stack;
            _sidebarSectionStacks[1] = sec1Stack;
            _sidebarSectionStacks[2] = bottomMainTabStrip;
            _bottomMainTabStrip = bottomMainTabStrip;

            Border sec0Border = new Border { Child = sec0Stack, VerticalAlignment = VerticalAlignment.Stretch };
            Border sec1Border = new Border { Child = sec1Stack, VerticalAlignment = VerticalAlignment.Stretch };
            Border sec2Border = new Border { Child = bottomMainTabStrip, VerticalAlignment = VerticalAlignment.Stretch };
            _leftSidebarSectionBorders[0] = sec0Border;
            _leftSidebarSectionBorders[1] = sec1Border;
            _leftSidebarSectionBorders[2] = sec2Border;

            Grid bottomOuterHost = new Grid
            {
                Margin = new Thickness(0),
                VerticalAlignment = VerticalAlignment.Stretch
            };
            _bottomOuterSidebarHost = bottomOuterHost;

            string[] tabTitles = new string[]
            {
                "Live Connections",     // 0
                "Blocked",              // 1
                "Logging",              // 2
                "Policies",             // 3
                "Allowlist & System",   // 4
                "Forensics",            // 5
                "About",                // 6
                "Local Network",        // 7
                "Ignored",              // 8
                "Access Logging",       // 9
                "Settings",             // 10
                "LLM",                  // 11
                "Threat Vault",         // 12
                "Dashboard",            // 13
                "Admin"                 // 14 (Tier 2+ Multi-Account Administration Console, pinned directly above Settings)
            };
            _baseTabTitles = tabTitles;
            _tabButtons = new Button[tabTitles.Length];

            int[] topPrimaryOrder = new int[] { 13, 0, 7, 1, 4, 8, 2 };
            for (int di = 0; di < topPrimaryOrder.Length; di++)
            {
                int capturedIdx = topPrimaryOrder[di];
                Button deckTb = WidgetTheme.MakeLeftVerticalDeckTabButton(tabTitles[capturedIdx], WidgetTheme.BrushTextSecondary, Brushes.Transparent, Brushes.Transparent, new Thickness(8, 5, 8, 5));
                WidgetTheme.SetExcludeFromAppFontScaling(deckTb, true);
                deckTb.Click += delegate { SelectTab(capturedIdx); };
                _tabButtons[capturedIdx] = deckTb;
                sec0Stack.Children.Add(deckTb);
            }
            sectionsPanel.Children.Add(sec0Border);

            Border tabSep = new Border
            {
                Height = 1.5,
                Background = SurfaceThemePalette.CleanDarkTopShelfLineBrush,
                Margin = new Thickness(4, 6, 6, 6),
                HorizontalAlignment = HorizontalAlignment.Center
            };
            _sidebarDividerLines[0] = tabSep;
            sectionsPanel.Children.Add(tabSep);

            int[] midFeatureOrder = new int[] { 3, 5, 12, 11 };
            for (int pi = 0; pi < midFeatureOrder.Length; pi++)
            {
                int capturedIdx = midFeatureOrder[pi];
                Button deckTb = WidgetTheme.MakeLeftVerticalDeckTabButton(tabTitles[capturedIdx], WidgetTheme.BrushTextSecondary, Brushes.Transparent, Brushes.Transparent, new Thickness(8, 5, 8, 5));
                if (capturedIdx == 11)
                {
                    deckTb.Visibility = Visibility.Collapsed;
                    deckTb.ToolTip = "Multi-Agent Defensive Forensics LLM Deck (Director + 4 Sub-Agents, Decisions & Forensic Discovery Map)";
                }
                WidgetTheme.SetExcludeFromAppFontScaling(deckTb, true);
                deckTb.Click += delegate { SelectTab(capturedIdx); };
                _tabButtons[capturedIdx] = deckTb;
                sec1Stack.Children.Add(deckTb);
            }
            sectionsPanel.Children.Add(sec1Border);

            // Bottom Section 3: Admin (Tier 2+ authorized accounts), Settings & About buttons
            Border bottomSep = new Border
            {
                Height = 1.5,
                Background = SurfaceThemePalette.CleanDarkTopShelfLineBrush,
                Margin = new Thickness(4, 6, 6, 6),
                HorizontalAlignment = HorizontalAlignment.Center
            };
            _sidebarDividerLines[1] = bottomSep;
            sectionsPanel.Children.Add(bottomSep);

            int[] bottomPinnedOrder = new int[] { 14, 10, 6 };
            for (int bi = 0; bi < bottomPinnedOrder.Length; bi++)
            {
                int capturedIdx = bottomPinnedOrder[bi];
                Button deckTb = WidgetTheme.MakeLeftVerticalDeckTabButton(tabTitles[capturedIdx], WidgetTheme.BrushTextSecondary, Brushes.Transparent, Brushes.Transparent, new Thickness(8, 5, 8, 5));
                if (capturedIdx == 14)
                {
                    deckTb.ToolTip = "Subscription & Multi-Account Administration Console (Seats, Roles, Granular Permissions, Recovery & MFA)";
                }
                WidgetTheme.SetExcludeFromAppFontScaling(deckTb, true);
                deckTb.Click += delegate { SelectTab(capturedIdx); };
                _tabButtons[capturedIdx] = deckTb;
                bottomMainTabStrip.Children.Add(deckTb);
            }
            bottomOuterHost.Children.Add(sec2Border);
            sectionsPanel.Children.Add(bottomOuterHost);

            tabScroll.Content = sectionsPanel;
            Grid.SetRow(tabScroll, 1);
            Grid.SetRowSpan(tabScroll, 2);
            leftRailGrid.Children.Add(tabScroll);

            leftNavBorder.Child = leftRailGrid;
            Grid.SetColumn(leftNavBorder, 0);
            contentHost.Children.Add(leftNavBorder);

            // RIGHT COLUMN: Row 0 = Centered Sub/Sub-Sub Tabs + Right-Aligned Quick Block/Filter/Pause + BLOCK TRAFFIC; Row 1 = Clean Unboxed Page Canvas
            Grid rightColumnGrid = new Grid();
            _workspaceRightColumnGrid = rightColumnGrid;
            rightColumnGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            rightColumnGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Border topToolbarBorder = new Border
            {
                Background = Brushes.Transparent,
                BorderBrush = Brushes.Transparent,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(4, 4, 10, 0)
            };
            _topSubNavBannerBorder = topToolbarBorder;
            SurfaceThemePalette.ApplyTabBannerStrip(topToolbarBorder, "banner.sub_tabs");
            Panel.SetZIndex(topToolbarBorder, 28);

            Grid navRowGrid = new Grid();
            navRowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) }); // Centered Sub & Sub-Sub Tabs
            navRowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });                      // Right-aligned Quick Block / Filter / Pause
            navRowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });                      // BLOCK TRAFFIC sign

            _unifiedTopSubTabsPanel = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Bottom,
                Margin = new Thickness(6, 0, 10, 0)
            };
            Grid.SetColumn(_unifiedTopSubTabsPanel, 0);
            navRowGrid.Children.Add(_unifiedTopSubTabsPanel);

            StackPanel inlineTools = BuildInlineNavToolbarGroup();
            _topInlineToolbarGroup = inlineTools;
            inlineTools.HorizontalAlignment = HorizontalAlignment.Right;
            inlineTools.VerticalAlignment = VerticalAlignment.Center;
            inlineTools.Margin = new Thickness(0, 0, 8, 4);
            Grid.SetColumn(inlineTools, 1);
            navRowGrid.Children.Add(inlineTools);

            _emergencyStopSignBtn = WidgetTheme.Make3dEmergencyStopResumeButton(false);
            _emergencyStopSignBtn.VerticalAlignment = VerticalAlignment.Center;
            _emergencyStopSignBtn.Margin = new Thickness(0, 0, 0, 4);
            WidgetTheme.SetExcludeFromAppFontScaling(_emergencyStopSignBtn, true);
            _emergencyStopSignBtn.Click += delegate { OnEmergencyStopResumeClicked(); };
            Grid.SetColumn(_emergencyStopSignBtn, 2);
            navRowGrid.Children.Add(_emergencyStopSignBtn);

            topToolbarBorder.Child = navRowGrid;
            Grid.SetRow(topToolbarBorder, 0);
            rightColumnGrid.Children.Add(topToolbarBorder);

            _tabPanels = new Grid[]
            {
                BuildLiveConnectionsPanel(),
                BuildBlockedEventsPanel(),
                BuildLoggingPanel(),
                BuildRegionPolicyPanel(),
                BuildAllowlistSystemPanel(),
                BuildForensicsPanel(),
                BuildAboutPanel(),
                BuildLocalLanPanel(),
                BuildIgnoredPanel(),
                new Grid { Visibility = Visibility.Collapsed },
                BuildSettingsPanel(),
                BuildLlmPanel(),
                BuildThreatVaultPanel(),
                BuildExecutiveDashboardPanel(),
                BuildAdminMainPanel()
            };

            if (_forensicsSubNavBorder != null) _forensicsSubNavBorder.Visibility = Visibility.Collapsed;
            if (_settingsWorkspace != null)
            {
                if (_settingsWorkspace.InternalSubNavBarBorder != null)
                {
                    _settingsWorkspace.InternalSubNavBarBorder.Visibility = Visibility.Collapsed;
                }
                _settingsWorkspace.OnSubPageChanged = delegate { SyncUnifiedTopSubTabsBar(); };
                if (_settingsWorkspace.SurfaceColorsEditor != null)
                {
                    _settingsWorkspace.SurfaceColorsEditor.OnCategoryFilterChanged = delegate { SyncUnifiedTopSubTabsBar(); };
                }
            }
            if (_forensicHeatmapsWorkspace != null)
            {
                _forensicHeatmapsWorkspace.OnModeChanged = delegate { SyncUnifiedTopSubTabsBar(); };
            }
            if (_llmWorkspace != null)
            {
                _llmWorkspace.OnSubPageChanged = delegate { SyncUnifiedTopSubTabsBar(); };
            }
            if (_threatVaultWorkspace != null)
            {
                _threatVaultWorkspace.OnSubPageChanged = delegate { SyncUnifiedTopSubTabsBar(); };
            }

            Grid pagesStage = new Grid();
            for (int i = 0; i < _tabPanels.Length; i++)
            {
                pagesStage.Children.Add(_tabPanels[i]);
            }

            _subSubDropdownPanel = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };
            _subSubDropdownBorder = new Border
            {
                Background = SurfaceThemePalette.CleanDarkWorkspaceBrush,
                BorderBrush = SurfaceThemePalette.CleanDarkTopShelfLineBrush,
                BorderThickness = new Thickness(1.4, 0, 1.4, 1.4),
                CornerRadius = new CornerRadius(0, 0, 8, 8),
                Padding = new Thickness(10, 3.5, 10, 4.5),
                Margin = new Thickness(0, -8, 0, 8),
                HorizontalAlignment = HorizontalAlignment.Left,
                Visibility = Visibility.Collapsed,
                Child = _subSubDropdownPanel
            };
            SurfaceThemePalette.SetExcludeFromSurfaceTint(_subSubDropdownBorder, true);
            Panel.SetZIndex(_subSubDropdownBorder, 26);

            Grid cardDeckInnerGrid = new Grid();
            cardDeckInnerGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            cardDeckInnerGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            Grid.SetRow(_subSubDropdownBorder, 0);
            cardDeckInnerGrid.Children.Add(_subSubDropdownBorder);
            Grid.SetRow(pagesStage, 1);
            cardDeckInnerGrid.Children.Add(pagesStage);

            Grid workspaceAndAvatarSplit = new Grid();
            workspaceAndAvatarSplit.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            workspaceAndAvatarSplit.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _cardDeckHost = new Grid();
            _cardDeckFrontBorder = new Border
            {
                Background = SurfaceThemePalette.CleanDarkWorkspaceBrush,
                BorderBrush = SurfaceThemePalette.CleanDarkTopShelfLineBrush,
                BorderThickness = new Thickness(0, 1.4, 0, 0),
                CornerRadius = new CornerRadius(0),
                Padding = new Thickness(10, 8, 10, 8),
                Child = cardDeckInnerGrid
            };
            _cardDeckFrontBorder.SizeChanged += delegate { AlignSubSubDropdownUnderActiveSubTab(); };
            _cardDeckHost.Children.Add(_cardDeckFrontBorder);
            Grid.SetColumn(_cardDeckHost, 0);
            workspaceAndAvatarSplit.Children.Add(_cardDeckHost);

            _isAiAvatarEnabled = UserDisplaySettings.Current.EnableAiAvatar;
            string avatarAssetsDir = System.IO.Path.Combine(_baseDir, "assets", "avatars");
            _liveAiAvatarDock = new LiveAiAvatarDockControl(
                avatarAssetsDir,
                UserDisplaySettings.Current.AiAvatarPreset,
                DispatchAiAvatarOperatorQuery,
                delegate
                {
                    SetAiAvatarEnabled(false, true);
                },
                delegate(string newPreset)
                {
                    UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                    {
                        s.AiAvatarPreset = newPreset;
                    }, false);
                });
            _liveAiAvatarDock.Visibility = Visibility.Collapsed;
            Grid.SetColumn(_liveAiAvatarDock, 1);
            workspaceAndAvatarSplit.Children.Add(_liveAiAvatarDock);

            Grid.SetRow(workspaceAndAvatarSplit, 1);
            rightColumnGrid.Children.Add(workspaceAndAvatarSplit);

            Grid.SetColumn(rightColumnGrid, 1);
            contentHost.Children.Add(rightColumnGrid);
            ApplyLeftSidebarSectionStyles();

            Grid.SetRow(contentHost, 3);
            root.Children.Add(contentHost);

            // --- ROW 4: STATUS FOOTER BAR (Left Status · FW Mode & Status · Data Transfer Speeds · CNSA 2.0 / GeoIP Info) ---
            Border footer = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 1, 0, 0),
                CornerRadius = new CornerRadius(0, 0, 10, 10),
                Padding = new Thickness(14, 5, 14, 5),
                MinHeight = 30
            };
            Grid footerGrid = new Grid();
            footerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            footerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            footerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            footerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _footerLeftText = WidgetTheme.MakeSingleLineText("Initializing WFP & Offline GeoIP Engine...", 11.2, FontWeights.Normal, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            _footerLeftText.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(_footerLeftText, 0);
            footerGrid.Children.Add(_footerLeftText);

            Grid.SetColumn(_expProfileBadge, 1);
            footerGrid.Children.Add(_expProfileBadge);

            Grid.SetColumn(_expSpeedPill, 2);
            footerGrid.Children.Add(_expSpeedPill);

            _footerRightText = WidgetTheme.MakeSingleLineText("Offline GeoIP DB Ready", 11.2, FontWeights.SemiBold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            _footerRightText.Margin = new Thickness(10, 0, 0, 0);
            _footerRightText.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(_footerRightText, 3);
            footerGrid.Children.Add(_footerRightText);

            footer.Child = footerGrid;
            _expFooterBorder = footer;
            Grid.SetRow(footer, 4);
            root.Children.Add(footer);

            // --- ROW 5: VERY BOTTOM WARMACHINE LLM & SYSTEM RESOURCE TELEMETRY BAR (Below all workspace windows/maps; visible only when Activate LLM is ON) ---
            _warmachineBottomBanner = new WarmachineBottomResourceBannerControl(
                delegate(string rangeKey, long zoomStart, long zoomEnd, bool waitInv)
                {
                    RequestRefreshWarmachineBannerTelemetry(rangeKey, zoomStart, zoomEnd, waitInv);
                },
                delegate
                {
                    RequestResetWarmachineContextCounter();
                },
                SetFooterNotice);
            Grid.SetRow(_warmachineBottomBanner.BottomRowElement, 5);
            root.Children.Add(_warmachineBottomBanner.BottomRowElement);

            // Upward-expanding hardware / context / historical power popover overlay (sits cleanly above Row 5)
            Grid.SetRow(_warmachineBottomBanner.PopoverOverlayElement, 0);
            Grid.SetRowSpan(_warmachineBottomBanner.PopoverOverlayElement, 5);
            Panel.SetZIndex(_warmachineBottomBanner.PopoverOverlayElement, 960);
            root.Children.Add(_warmachineBottomBanner.PopoverOverlayElement);

            // --- HIGH-Z-INDEX MULTI-INTERFACE DROPDOWN OVERLAY (Anchored below top NIC button) ---
            _nicDropdownBackdrop = BuildHeaderInterfacesDropdownOverlay();
            Grid.SetRow(_nicDropdownBackdrop, 0);
            Grid.SetRowSpan(_nicDropdownBackdrop, 6);
            Panel.SetZIndex(_nicDropdownBackdrop, 950);
            root.Children.Add(_nicDropdownBackdrop);

            // --- MANDATORY AUTHENTICATION, FIRST-INSTALL 120-LETTER EC RECOVERY KEY & OS SSO GATE OVERLAY ---
            _mandatoryAuthOverlay = new MandatoryAuthenticationOverlayControl(
                this,
                _baseDir,
                delegate(IpcRequest r) { return SendPriorityBackendCommandOffLock(r, 10000); },
                delegate(string issuedToken, ActiveAccountContextDto signedCtx)
                {
                    _activeAccountSessionToken = issuedToken ?? "";
                    _isConsoleLockedByMinimize = false;
                    if (_mandatoryAuthOverlay != null) _mandatoryAuthOverlay.Visibility = Visibility.Collapsed;
                    SyncCompactAuthWindowMode(false);
                    ApplyActiveAccountContextToUi(signedCtx);
                    EnsureFullScreenAfterLogin();
                    int postLoginDefaultTab = (IsLicenseTierAllowedInUi(1) && IsMainTabAllowedForCurrentAccount(13))
                        ? 13
                        : ResolveSafeFallbackMainTab();
                    SelectTab(postLoginDefaultTab);
                    RestoreParkedSecondaryWindowsAfterUnlock();
                    SendBackendCommandAsync(new IpcRequest { Command = "GET_SNAPSHOT" }, delegate(IpcResponse snapResp)
                    {
                        if (snapResp != null && snapResp.Snapshot != null)
                        {
                            _lastSnapshot = snapResp.Snapshot;
                            ApplySnapshotToUi();
                        }
                    });
                    if (signedCtx != null && signedCtx.IsAuthenticated)
                    {
                        SetFooterNotice("Authenticated as '" + signedCtx.Username + "' (" + signedCtx.Role + " · " + signedCtx.PlanDisplayName + ").");
                    }
                },
                OnDragSurfaceMouseDown,
                HideToSystemTray);
            _mandatoryAuthOverlay.LayoutSizeChanged += delegate
            {
                if (_isCompactAuthWindowMode && !_isBannerMode)
                {
                    UpdateCompactAuthWindowAutoSizeAndBounds(false);
                }
            };
            _mandatoryAuthOverlay.IsVisibleChanged += delegate
            {
                SyncCompactAuthWindowMode(false);
            };
            _mandatoryAuthOverlay.Visibility = Visibility.Collapsed;
            // Span entire window (Rows 0..5) while hiding top status banner & workspace chrome in compact 3D glow login mode!
            Grid.SetRow(_mandatoryAuthOverlay, 0);
            Grid.SetRowSpan(_mandatoryAuthOverlay, 6);
            Panel.SetZIndex(_mandatoryAuthOverlay, 1950);
            root.Children.Add(_mandatoryAuthOverlay);

            // --- COMMERCIAL FULL-LOCK POST-QUANTUM LICENSE ACTIVATION GATE OVERLAY ---
            _licenseFullLockOverlay = new LicenseActivationControl(
                true,
                SubmitLicenseActivationFromUi,
                OnDragSurfaceMouseDown,
                HideToSystemTray,
                delegate { HideToSystemTray(); });
            _licenseFullLockOverlay.Visibility = Visibility.Collapsed;
            Grid.SetRow(_licenseFullLockOverlay, 0);
            Grid.SetRowSpan(_licenseFullLockOverlay, 6);
            Panel.SetZIndex(_licenseFullLockOverlay, 2000);
            root.Children.Add(_licenseFullLockOverlay);

            SelectTab(13);
            return root;
        }

        private Grid BuildHeaderInterfacesDropdownOverlay()
        {
            Grid backdrop = new Grid
            {
                Background = new SolidColorBrush(Color.FromArgb(65, 2, 6, 14)),
                Visibility = Visibility.Collapsed
            };
            backdrop.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (ReferenceEquals(e.OriginalSource, backdrop))
                {
                    e.Handled = true;
                    CloseHeaderInterfacesDropdown();
                }
            };

            _nicDropdownCard = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(1.2),
                CornerRadius = new CornerRadius(7),
                Padding = new Thickness(12, 10, 12, 10),
                Width = 875,
                MaxHeight = 420,
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(190, 50, 12, 12)
            };

            StackPanel cardStack = new StackPanel();

            Grid hdr = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock title = WidgetTheme.MakeSingleLineText(
                "NETWORK INTERFACES  ·  MAC, IP & CONNECTION SPEED",
                10.8,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            title.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(title, 0);
            hdr.Children.Add(title);

            _nicDropdownCountBadge = WidgetTheme.MakeSingleLineText("0 Interfaces", 10.2, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            _nicDropdownCountBadge.VerticalAlignment = VerticalAlignment.Center;
            _nicDropdownCountBadge.Margin = new Thickness(8, 0, 10, 0);
            Grid.SetColumn(_nicDropdownCountBadge, 1);
            hdr.Children.Add(_nicDropdownCountBadge);

            Button closeDropBtn = WidgetTheme.MakeTacticalButton("✕", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 1.5, 7, 1.5));
            closeDropBtn.MinHeight = 22;
            closeDropBtn.Click += delegate { CloseHeaderInterfacesDropdown(); };
            Grid.SetColumn(closeDropBtn, 2);
            hdr.Children.Add(closeDropBtn);
            cardStack.Children.Add(hdr);

            ScrollViewer rowsScroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                MaxHeight = 310
            };
            _nicDropdownRowsHost = new StackPanel();
            rowsScroll.Content = _nicDropdownRowsHost;
            cardStack.Children.Add(rowsScroll);

            Border ftr = new Border
            {
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(0, 7, 0, 0),
                Margin = new Thickness(0, 6, 0, 0)
            };
            Grid ftrGrid = new Grid();
            ftrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            ftrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock ftrNote = WidgetTheme.MakeSingleLineText(
                "Top header displays the connection carrying current traffic by default · Click Forensics on any NIC to filter its transfers",
                9.9,
                FontWeights.Normal,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontUi);
            _nicDropdownFooterNote = ftrNote;
            ftrNote.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(ftrNote, 0);
            ftrGrid.Children.Add(ftrNote);

            Button viewAboutNicsBtn = WidgetTheme.MakeTacticalButton("Full Table on About Page ↗", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(9, 2.5, 9, 2.5));
            viewAboutNicsBtn.MinHeight = 23;
            viewAboutNicsBtn.Margin = new Thickness(10, 0, 0, 0);
            viewAboutNicsBtn.Click += delegate
            {
                CloseHeaderInterfacesDropdown();
                SelectTab(6);
            };
            Grid.SetColumn(viewAboutNicsBtn, 1);
            ftrGrid.Children.Add(viewAboutNicsBtn);
            ftr.Child = ftrGrid;
            cardStack.Children.Add(ftr);

            _nicDropdownCard.Child = cardStack;
            backdrop.Children.Add(_nicDropdownCard);
            return backdrop;
        }

        public void ToggleHeaderInterfacesDropdown()
        {
            if (IsConsoleLockedAtAuthGate || _nicDropdownBackdrop == null) return;
            if (_nicDropdownBackdrop.Visibility == Visibility.Visible)
            {
                CloseHeaderInterfacesDropdown();
            }
            else
            {
                OpenHeaderInterfacesDropdown();
            }
        }

        public void OpenHeaderInterfacesDropdown()
        {
            if (_nicDropdownBackdrop == null) return;
            RebuildHeaderInterfacesDropdownRows(_lastSnapshot);
            try
            {
                if (_expNicBtn != null && _expandedRoot != null && _expNicBtn.IsVisible)
                {
                    Point pt = _expNicBtn.TransformToAncestor(_expandedRoot).Transform(new Point(0, _expNicBtn.ActualHeight + 4));
                    double maxLeft = Math.Max(12.0, _expandedRoot.ActualWidth - _nicDropdownCard.Width - 14.0);
                    double left = WidgetTheme.ClampSafe(pt.X, 12.0, maxLeft);
                    double top = Math.Max(44.0, pt.Y);
                    _nicDropdownCard.Margin = new Thickness(left, top, 12, 12);
                }
            }
            catch { }
            _nicDropdownBackdrop.Visibility = Visibility.Visible;
        }

        public void CloseHeaderInterfacesDropdown()
        {
            if (_nicDropdownBackdrop != null)
            {
                _nicDropdownBackdrop.Visibility = Visibility.Collapsed;
            }
        }

        private void RebuildHeaderInterfacesDropdownRows(TelemetrySnapshot s)
        {
            if (_nicDropdownRowsHost == null) return;
            _nicDropdownRowsHost.Children.Clear();

            List<NetworkInterfaceDetailInfo> nics = BuildEffectiveInterfaceList(s);
            if (_nicDropdownCountBadge != null)
            {
                _nicDropdownCountBadge.Text = string.Format("{0} Interface{1} with MAC", nics.Count, nics.Count == 1 ? "" : "s");
            }

            for (int i = 0; i < nics.Count; i++)
            {
                NetworkInterfaceDetailInfo nic = nics[i];
                if (nic == null) continue;

                bool isPrimary = nic.IsCurrentTrafficPrimary;
                Brush accent = isPrimary ? WidgetTheme.BrushEmerald : (nic.IsUp ? WidgetTheme.BrushCyan : WidgetTheme.BrushTextMuted);
                Brush rowBg = isPrimary ? new SolidColorBrush(Color.FromArgb(32, 16, 185, 129)) : WidgetTheme.BrushCardBg;
                Brush rowBd = isPrimary ? WidgetTheme.BrushEmerald : WidgetTheme.BrushBorder;

                Border rowCard = new Border
                {
                    Background = rowBg,
                    BorderBrush = rowBd,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(5),
                    Padding = new Thickness(10, 7, 10, 7),
                    Margin = new Thickness(0, 0, 0, 5)
                };

                Grid rg = new Grid();
                rg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                rg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                StackPanel leftStack = new StackPanel();
                StackPanel topLine = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 0, 2) };

                Border statusPill = new Border
                {
                    Background = isPrimary ? WidgetTheme.BrushEmeraldDim : (nic.IsUp ? WidgetTheme.BrushCyanDim : WidgetTheme.BrushCardAltBg),
                    BorderBrush = accent,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(4),
                    Padding = new Thickness(6, 1, 6, 1),
                    Margin = new Thickness(0, 0, 8, 0),
                    Child = WidgetTheme.MakeSingleLineText(
                        isPrimary ? "● CURRENT TRAFFIC" : (nic.IsUp ? "● CONNECTED" : "○ STANDBY"),
                        9.2,
                        FontWeights.Bold,
                        accent,
                        WidgetTheme.FontMono)
                };
                topLine.Children.Add(statusPill);

                topLine.Children.Add(WidgetTheme.MakeSingleLineText(
                    string.Format("{0}  ({1})", nic.Name ?? "NIC", nic.ConnectionType ?? "Ethernet"),
                    11.5,
                    FontWeights.Bold,
                    WidgetTheme.BrushTextPrimary,
                    WidgetTheme.FontUi));

                if (!string.IsNullOrEmpty(nic.Description))
                {
                    TextBlock hwDesc = WidgetTheme.MakeSingleLineText("  —  " + nic.Description, 10.4, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
                    topLine.Children.Add(hwDesc);
                }
                leftStack.Children.Add(topLine);

                string ipTxt = !string.IsNullOrEmpty(nic.IpAddress) ? nic.IpAddress : "No IPv4";
                string macTxt = !string.IsNullOrEmpty(nic.MacAddress) ? nic.MacAddress : "—";
                string spdTxt = !string.IsNullOrEmpty(nic.LinkSpeed) ? nic.LinkSpeed : "—";
                string totTxt = !string.IsNullOrEmpty(nic.TotalBytesText) ? nic.TotalBytesText : ForensicTransferStore.FormatByteSize(nic.TotalBytes);
                string rateTxt = nic.IsUp && !string.IsNullOrEmpty(nic.LiveThroughputText) ? ("   ·   " + nic.LiveThroughputText) : "";

                TextBlock metaLine = WidgetTheme.MakeSingleLineText(
                    string.Format("IP: {0}   ·   MAC: {1}   ·   Speed: {2}   ·   Total: {3}{4}",
                        ipTxt, macTxt, spdTxt, totTxt, rateTxt),
                    10.6,
                    FontWeights.SemiBold,
                    WidgetTheme.BrushTextSecondary,
                    WidgetTheme.FontMono);
                leftStack.Children.Add(metaLine);

                Grid.SetColumn(leftStack, 0);
                rg.Children.Add(leftStack);

                StackPanel actBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(10, 0, 0, 0) };
                string capturedName = nic.Name ?? "ALL";
                string capturedCopy = string.Format("{0} ({1}) | IP {2} | MAC {3} | Speed {4} | Total {5}",
                    nic.Name, nic.ConnectionType, ipTxt, macTxt, spdTxt, totTxt);

                if (IsLicenseTierAllowedInUi(2))
                {
                    Button forensicsNicBtn = WidgetTheme.MakeTacticalButton("Forensics ↗", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(8, 3, 8, 3));
                    forensicsNicBtn.MinHeight = 24;
                    forensicsNicBtn.Margin = new Thickness(0, 0, 5, 0);
                    forensicsNicBtn.ToolTip = "Open Forensic Connection Speed & Data Transfer History filtered to " + capturedName;
                    forensicsNicBtn.Click += delegate
                    {
                        CloseHeaderInterfacesDropdown();
                        OpenForensicDataTransferHistoryForInterface(capturedName);
                    };
                    actBtns.Children.Add(forensicsNicBtn);
                }

                Button copyNicBtn = WidgetTheme.MakeTacticalButton("Copy", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 3, 7, 3));
                copyNicBtn.MinHeight = 24;
                copyNicBtn.ToolTip = "Copy interface MAC, IP & link speed";
                copyNicBtn.Click += delegate
                {
                    try { Clipboard.SetText(capturedCopy); } catch { }
                    SetFooterNotice("Copied interface details: " + capturedCopy);
                };
                actBtns.Children.Add(copyNicBtn);

                Grid.SetColumn(actBtns, 1);
                rg.Children.Add(actBtns);

                rowCard.Child = rg;
                _nicDropdownRowsHost.Children.Add(rowCard);
            }
        }

        private List<NetworkInterfaceDetailInfo> BuildEffectiveInterfaceList(TelemetrySnapshot s)
        {
            if (s != null && s.NetworkInterfaces != null && s.NetworkInterfaces.Count > 0)
            {
                return s.NetworkInterfaces;
            }
            List<NetworkInterfaceDetailInfo> fallback = new List<NetworkInterfaceDetailInfo>();
            if (s != null)
            {
                fallback.Add(new NetworkInterfaceDetailInfo
                {
                    Name = !string.IsNullOrEmpty(s.ActiveInterfaceName) ? s.ActiveInterfaceName : "Ethernet",
                    Description = s.ActiveInterfaceDescription ?? "",
                    ConnectionType = !string.IsNullOrEmpty(s.ActiveConnectionType) ? s.ActiveConnectionType : "Ethernet",
                    IsUp = true,
                    IsCurrentTrafficPrimary = true,
                    StatusBadge = "ACTIVE TRAFFIC",
                    MacAddress = !string.IsNullOrEmpty(s.ActiveInterfaceMac) ? s.ActiveInterfaceMac : "—",
                    IpAddress = s.ActiveInterfaceIp ?? "",
                    LinkSpeed = !string.IsNullOrEmpty(s.ActiveInterfaceLinkSpeed) ? s.ActiveInterfaceLinkSpeed : "Active",
                    FirewallProfile = s.ActiveFirewallProfile ?? "Private",
                    FirewallEnabled = s.ActiveProfileFirewallOn,
                    LiveThroughputText = s.DataSpeedSummary ?? "",
                    RxBytes = s.ActiveInterfaceRxBytes,
                    TxBytes = s.ActiveInterfaceTxBytes,
                    TotalBytes = s.ActiveInterfaceTotalBytes,
                    TotalBytesText = !string.IsNullOrEmpty(s.ActiveInterfaceTotalText) ? s.ActiveInterfaceTotalText : "0 B"
                });
            }
            return fallback;
        }

        private void RegisterSortableAutoGrid(DataGrid grid)
        {
            WidgetTheme.StyleDarkDataGrid(grid);
            WidgetTheme.SetGridCopyNoticeHandler(grid, SetFooterNotice);
            grid.Sorting += delegate(object sender, DataGridSortingEventArgs e)
            {
                if (string.IsNullOrEmpty(e.Column.SortMemberPath)) return;
                ListSortDirection nextDir = e.Column.SortDirection == ListSortDirection.Ascending
                    ? ListSortDirection.Descending
                    : ListSortDirection.Ascending;
                _gridSortStates[grid] = new GridSortState
                {
                    SortMemberPath = e.Column.SortMemberPath,
                    Direction = nextDir
                };
            };
        }

        private void ApplySavedSortDescription(DataGrid grid)
        {
            if (grid == null || grid.ItemsSource == null) return;
            GridSortState saved;
            if (_gridSortStates.TryGetValue(grid, out saved) && !string.IsNullOrEmpty(saved.SortMemberPath))
            {
                ICollectionView view = CollectionViewSource.GetDefaultView(grid.ItemsSource);
                if (view != null)
                {
                    if (view.SortDescriptions.Count != 1 ||
                        !string.Equals(view.SortDescriptions[0].PropertyName, saved.SortMemberPath, StringComparison.Ordinal) ||
                        view.SortDescriptions[0].Direction != saved.Direction)
                    {
                        view.SortDescriptions.Clear();
                        view.SortDescriptions.Add(new SortDescription(saved.SortMemberPath, saved.Direction));
                    }
                }
                for (int i = 0; i < grid.Columns.Count; i++)
                {
                    DataGridColumn col = grid.Columns[i];
                    if (string.Equals(col.SortMemberPath, saved.SortMemberPath, StringComparison.Ordinal))
                        col.SortDirection = saved.Direction;
                    else
                        col.SortDirection = null;
                }
            }
        }

        private void BindGridPreservingSort(DataGrid grid, IList items)
        {
            if (grid == null) return;
            grid.ItemsSource = items;
            ApplySavedSortDescription(grid);
            StabilizeGridColumnHighWaterWidths(grid);
        }

        private static string GetConnectionRowKey(ConnectionRecord c)
        {
            if (c == null) return "";
            if (!string.IsNullOrEmpty(c.Key)) return c.Key;
            return string.Format("{0}|{1}|{2}|{3}|{4}",
                c.Protocol ?? "TCP",
                c.SourceEndpoint ?? "",
                c.DestinationEndpoint ?? "",
                c.ProcessId,
                c.Direction ?? "OUT");
        }

        private void SyncLiveConnectionsSmooth(List<ConnectionRecord> incoming)
        {
            if (_liveGrid == null) return;
            if (_liveGrid.ItemsSource == null)
            {
                _liveGrid.ItemsSource = _liveRows;
            }
            if (_liveGrid.IsMouseCaptureWithin)
            {
                return;
            }

            List<ConnectionRecord> nextList = incoming ?? new List<ConnectionRecord>();
            Dictionary<string, ConnectionRecord> nextMap = new Dictionary<string, ConnectionRecord>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < nextList.Count; i++)
            {
                ConnectionRecord c = nextList[i];
                string rk = GetConnectionRowKey(c);
                if (!string.IsNullOrEmpty(rk) && !nextMap.ContainsKey(rk))
                {
                    nextMap[rk] = c;
                }
            }

            // 1. Update surviving connections in place & remove closed ones without resetting ItemsSource or scroll offset!
            HashSet<string> existingKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = _liveRows.Count - 1; i >= 0; i--)
            {
                ConnectionRecord cur = _liveRows[i];
                string curKey = GetConnectionRowKey(cur);
                ConnectionRecord updated;
                if (!string.IsNullOrEmpty(curKey) && nextMap.TryGetValue(curKey, out updated))
                {
                    cur.CopyMutableFrom(updated);
                    existingKeys.Add(curKey);
                }
                else
                {
                    _liveRows.RemoveAt(i);
                }
            }

            // 2. Insert newly opened sockets cleanly in deterministic slot without disturbing existing row indices
            for (int i = 0; i < nextList.Count; i++)
            {
                ConnectionRecord c = nextList[i];
                string rk = GetConnectionRowKey(c);
                if (string.IsNullOrEmpty(rk) || existingKeys.Contains(rk)) continue;
                existingKeys.Add(rk);
                c.IsRowChecked = _checkedLiveKeys.Contains(rk);
                int insertAt = Math.Min(i, _liveRows.Count);
                _liveRows.Insert(insertAt, c);
            }

            for (int i = 0; i < _liveRows.Count; i++)
            {
                ConnectionRecord c = _liveRows[i];
                if (c != null)
                {
                    string rk = GetConnectionRowKey(c);
                    c.IsRowChecked = !string.IsNullOrEmpty(rk) && _checkedLiveKeys.Contains(rk);
                }
            }
            UpdateTableCheckedCountBadge(_liveRows, _liveCheckedCountBadge);

            ApplySavedSortDescription(_liveGrid);
            StabilizeGridColumnHighWaterWidths(_liveGrid);
        }

        private void SyncBlockedEventsSmooth(List<FirewallEventRecord> incoming)
        {
            if (_blockedGrid == null) return;
            if (_blockedGrid.ItemsSource == null)
            {
                _blockedGrid.ItemsSource = _blockedRows;
            }
            if (_blockedGrid.IsMouseCaptureWithin)
            {
                return;
            }

            List<FirewallEventRecord> nextList = incoming ?? new List<FirewallEventRecord>();
            bool identical = (_blockedRows.Count == nextList.Count);
            if (identical)
            {
                for (int i = 0; i < nextList.Count; i++)
                {
                    if (_blockedRows[i].Sequence != nextList[i].Sequence ||
                        _blockedRows[i].HitCount != nextList[i].HitCount ||
                        _blockedRows[i].IsAcked != nextList[i].IsAcked ||
                        _blockedRows[i].ShowAllowButton != nextList[i].ShowAllowButton ||
                        !string.Equals(_blockedRows[i].Action, nextList[i].Action, StringComparison.Ordinal) ||
                        !string.Equals(_blockedRows[i].Reason, nextList[i].Reason, StringComparison.Ordinal) ||
                        !string.Equals(_blockedRows[i].TimestampUtcIso, nextList[i].TimestampUtcIso, StringComparison.Ordinal))
                    {
                        identical = false;
                        break;
                    }
                }
            }
            if (!identical)
            {
                _blockedRows.Clear();
                for (int i = 0; i < nextList.Count; i++)
                {
                    FirewallEventRecord ev = nextList[i];
                    if (ev != null)
                    {
                        ev.IsRowChecked = _checkedBlockedKeys.Contains(GetBlockedRowStableKey(ev));
                        _blockedRows.Add(ev);
                    }
                }
            }
            else
            {
                for (int i = 0; i < _blockedRows.Count; i++)
                {
                    FirewallEventRecord ev = _blockedRows[i];
                    if (ev != null)
                    {
                        ev.IsRowChecked = _checkedBlockedKeys.Contains(GetBlockedRowStableKey(ev));
                    }
                }
            }
            UpdateTableCheckedCountBadge(_blockedRows, _blockedCheckedCountBadge);
            ApplySavedSortDescription(_blockedGrid);
            StabilizeGridColumnHighWaterWidths(_blockedGrid);
        }

        private Border BuildTopHeaderQuickBlockBox()
        {
            Border quickBlockBorder = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(8, 2, 4, 2),
                Margin = new Thickness(10, 0, 10, 0),
                MinHeight = 27,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid qbGrid = new Grid();
            qbGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            qbGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(96) });
            qbGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock qbLbl = WidgetTheme.MakeSingleLineText("Quick Block: ", 10.5, FontWeights.Bold, WidgetTheme.BrushCrimson, WidgetTheme.FontUi);
            qbLbl.Cursor = Cursors.Hand;
            qbLbl.VerticalAlignment = VerticalAlignment.Center;
            qbLbl.ToolTip = "Click to open the Quick Block dialog (Single IP, CIDR, IP Range, or Domain)";
            qbLbl.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
                OpenQuickBlockWindow((_quickBlockBox.Text ?? "").Trim());
            };
            Grid.SetColumn(qbLbl, 0);
            qbGrid.Children.Add(qbLbl);

            _quickBlockBox = new TextBox
            {
                Background = Brushes.Transparent,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCrimson,
                BorderThickness = new Thickness(0),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.0,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = "Enter single IP (203.0.113.5), CIDR (203.0.113.0/24), IP range (203.0.113.1-203.0.113.99), or Domain (example.org)"
            };
            WidgetTheme.HardenTextInput(_quickBlockBox, InputSecurityGuard.MaxUiTargetLength);
            _quickBlockBox.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Enter)
                {
                    e.Handled = true;
                    OnQuickBlockClicked();
                }
            };
            Grid.SetColumn(_quickBlockBox, 1);
            qbGrid.Children.Add(_quickBlockBox);

            Button qbBtn = WidgetTheme.MakeTacticalButton("Block", WidgetTheme.BrushCrimson, WidgetTheme.BrushCrimsonDim, WidgetTheme.BrushCrimson, new Thickness(8, 1, 8, 1));
            qbBtn.MinHeight = 21;
            qbBtn.Margin = new Thickness(4, 0, 0, 0);
            qbBtn.Click += delegate { OnQuickBlockClicked(); };
            Grid.SetColumn(qbBtn, 2);
            qbGrid.Children.Add(qbBtn);
            quickBlockBorder.Child = qbGrid;
            return quickBlockBorder;
        }

        private StackPanel BuildInlineNavToolbarGroup()
        {
            StackPanel group = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 4, 4)
            };

            // 1. Inline Live Filter box
            Border searchBorder = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(7, 2, 7, 2),
                Margin = new Thickness(0, 0, 6, 0),
                MinHeight = 26,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid searchGrid = new Grid();
            searchGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            searchGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(84) });
            TextBlock searchLbl = WidgetTheme.MakeSingleLineText("Filter: ", 10.5, FontWeights.SemiBold, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            Grid.SetColumn(searchLbl, 0);
            searchGrid.Children.Add(searchLbl);

            _searchBox = new TextBox
            {
                Background = Brushes.Transparent,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(0),
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.2,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = "Instant live substring filter across active table rows"
            };
            WidgetTheme.HardenTextInput(_searchBox, InputSecurityGuard.MaxFilterQueryLength);
            _searchBox.TextChanged += delegate { ApplyGridsFromSnapshot(true); };
            Grid.SetColumn(_searchBox, 1);
            searchGrid.Children.Add(_searchBox);
            searchBorder.Child = searchGrid;
            group.Children.Add(searchBorder);

            // 2. Pause Row Updates control (each table provides its own local Edit Columns button)
            _chkPauseTables = WidgetTheme.MakeColoredCheckBox(
                "",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushTextSecondary);
            _chkPauseTables.Content = WidgetTheme.MakeSingleLineText(
                "Pause Row Updates",
                10.6,
                FontWeights.SemiBold,
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.FontUi);
            _chkPauseTables.Margin = new Thickness(0, 0, 6, 0);
            _chkPauseTables.VerticalAlignment = VerticalAlignment.Center;
            _chkPauseTables.ToolTip = "Freeze live table row updates during Blue Team triage while keeping kernel WFP enforcement, logging & KPIs running live";
            _chkPauseTables.Click += delegate
            {
                _pauseLiveTables = (_chkPauseTables.IsChecked == true);
                if (!_pauseLiveTables)
                {
                    ApplyGridsFromSnapshot(true);
                    SetFooterNotice("Resumed live table telemetry stream.");
                }
                else
                {
                    SetFooterNotice("Table rows paused for inspection — Kernel WFP enforcement & background audit logging remain 100% active.");
                }
            };
            group.Children.Add(_chkPauseTables);

            return group;
        }

        private void AnalyzeSelectedRowFromActiveTab()
        {
            if (_activeTabIndex == 0 && _liveGrid != null)
            {
                ConnectionRecord c = _liveGrid.SelectedItem as ConnectionRecord;
                if (c == null && _liveGrid.Items.Count > 0) c = _liveGrid.Items[0] as ConnectionRecord;
                if (c != null)
                {
                    InvestigateProcessAndOpenForensics(c.ProcessId, c.ProcessDisplay, c.ProcessPath);
                    return;
                }
            }
            else if (_activeTabIndex == 1 && _blockedGrid != null)
            {
                FirewallEventRecord b = _blockedGrid.SelectedItem as FirewallEventRecord;
                if (b == null && _blockedGrid.Items.Count > 0) b = _blockedGrid.Items[0] as FirewallEventRecord;
                if (b != null)
                {
                    InvestigateProcessAndOpenForensics(b.ProcessId, b.ProcessDisplay, b.ProcessPath);
                    return;
                }
            }
            else if (_activeTabIndex == 2 && _loggingGrid != null)
            {
                ConnectionRecord c = _loggingGrid.SelectedItem as ConnectionRecord;
                if (c == null && _loggingGrid.Items.Count > 0) c = _loggingGrid.Items[0] as ConnectionRecord;
                if (c != null)
                {
                    InvestigateProcessAndOpenForensics(c.ProcessId, c.ProcessDisplay, c.ProcessPath);
                    return;
                }
            }
            else if (_activeTabIndex == 7 && _lanGrid != null)
            {
                LanPeerRecord p = _lanGrid.SelectedItem as LanPeerRecord;
                if (p == null && _lanGrid.Items.Count > 0) p = _lanGrid.Items[0] as LanPeerRecord;
                if (p != null)
                {
                    InvestigateLanPeerProcess(p);
                    return;
                }
            }
            else if ((_activeTabIndex == 9 || (_activeTabIndex == 5 && _trafficSubViewIndex == 1)) && _accessWorkspace != null)
            {
                DataGrid ag = _accessWorkspace.PrimaryGrid;
                if (ag != null)
                {
                    AccessIpSummaryRow ipr = ag.SelectedItem as AccessIpSummaryRow;
                    if (ipr == null && ag.Items.Count > 0) ipr = ag.Items[0] as AccessIpSummaryRow;
                    if (ipr != null)
                    {
                        _accessWorkspace.PivotToProcessForensics(ipr.CallerPid, ipr.CallerProcessName, ipr.CallerProcessPath, ipr.VectorsSummary);
                        return;
                    }
                    AccessLedgerEventRow ler = ag.SelectedItem as AccessLedgerEventRow;
                    if (ler == null && ag.Items.Count > 0) ler = ag.Items[0] as AccessLedgerEventRow;
                    if (ler != null)
                    {
                        _accessWorkspace.PivotToProcessForensics(ler.CallerPid, ler.CallerProcessName, ler.CallerProcessPath, ler.VectorKind);
                        return;
                    }
                }
            }

            SelectTab(5);
            SetFooterNotice("Traffic Analysis opened — select an observed process or right-click any row / Access Logging card to analyze.");
        }

        private void InvestigateLanPeerProcess(LanPeerRecord p)
        {
            if (p == null) return;
            int pid = 0;
            string proc = (p.ProcessSummary ?? "").Trim();
            if (!string.IsNullOrEmpty(proc) && proc != "—" && !proc.StartsWith("ARP", StringComparison.OrdinalIgnoreCase))
            {
                int comma = proc.IndexOf(',');
                if (comma > 0) proc = proc.Substring(0, comma).Trim();
                int lp = proc.LastIndexOf('(');
                int rp = proc.LastIndexOf(')');
                if (lp > 0 && rp > lp)
                {
                    string inner = proc.Substring(lp + 1, rp - lp - 1).Replace("PID", "").Trim();
                    int.TryParse(inner, out pid);
                    proc = proc.Substring(0, lp).Trim();
                }
            }
            else
            {
                proc = "svchost.exe";
            }
            InvestigateProcessAndOpenForensics(pid, proc, "");
        }

        private void ResetActiveGridColumns()
        {
            DataGrid grid = GetActiveTabDataGrid();
            if (grid == null)
            {
                SetFooterNotice("No table columns to reset on the current page.");
                return;
            }
            List<double> baseMins;
            bool hasBase = _initialColMinWidths.TryGetValue(grid, out baseMins);
            for (int i = 0; i < grid.Columns.Count; i++)
            {
                DataGridColumn col = grid.Columns[i];
                if (hasBase && i < baseMins.Count)
                {
                    col.MinWidth = baseMins[i];
                }
                if (!col.Width.IsStar)
                {
                    col.Width = 0;
                    col.Width = DataGridLength.Auto;
                }
            }
            grid.UpdateLayout();
            SetFooterNotice("Reset column widths on active table view.");
        }

        private void StabilizeGridColumnHighWaterWidths(DataGrid grid)
        {
            if (grid == null) return;
            if (!_initialColMinWidths.ContainsKey(grid))
            {
                List<double> mins = new List<double>(grid.Columns.Count);
                for (int i = 0; i < grid.Columns.Count; i++)
                {
                    mins.Add(grid.Columns[i].MinWidth);
                }
                _initialColMinWidths[grid] = mins;
            }
            for (int i = 0; i < grid.Columns.Count; i++)
            {
                DataGridColumn col = grid.Columns[i];
                double aw = col.ActualWidth;
                if (aw > col.MinWidth + 1.0)
                {
                    double cap = col.MaxWidth < 2000 ? col.MaxWidth : 340.0;
                    col.MinWidth = Math.Min(cap, Math.Floor(aw));
                }
            }
        }

        private static void RefreshGridColumnAutoSizes(DataGrid grid)
        {
            if (grid == null) return;
            for (int i = 0; i < grid.Columns.Count; i++)
            {
                DataGridColumn col = grid.Columns[i];
                if (col.Width.IsAuto)
                {
                    col.Width = DataGridLength.Auto;
                }
            }
        }

        public void AutoFitWindowWidthToDisplayedColumns(bool repositionIfNeeded)
        {
            if (_isHiddenInTray || _isBannerMode || _isFullScreen || _isCompactAuthWindowMode || IsConsoleLockedAtAuthGate) return;
            UiReentrancyGuard.ScopeToken fitGuard;
            if (!UiReentrancyGuard.TryEnter("ui.main.autofit_width", 1, out fitGuard, _baseDir))
            {
                return;
            }
            using (fitGuard)
            {
                AutoFitWindowWidthToDisplayedColumnsCore(repositionIfNeeded);
            }
        }

        private void AutoFitWindowWidthToDisplayedColumnsCore(bool repositionIfNeeded)
        {

            DataGrid[] gridsToMeasure = repositionIfNeeded
                ? new DataGrid[] { _liveGrid, _blockedGrid, _loggingGrid, _countryGrid, _allowGrid }
                : new DataGrid[] { GetActiveTabDataGrid() };

            double maxSumCols = 0;
            for (int g = 0; g < gridsToMeasure.Length; g++)
            {
                DataGrid grid = gridsToMeasure[g];
                if (grid == null) continue;
                RefreshGridColumnAutoSizes(grid);
                grid.UpdateLayout();
                double sum = 0;
                for (int i = 0; i < grid.Columns.Count; i++)
                {
                    if (grid.Columns[i].Visibility != Visibility.Visible) continue;
                    double aw = grid.Columns[i].ActualWidth;
                    if (aw <= 1) aw = grid.Columns[i].MinWidth;
                    sum += aw;
                }
                if (sum > maxSumCols) maxSumCols = sum;
            }

            UpdateLayout();
            DataGrid activeGrid = GetActiveTabDataGrid();
            if (activeGrid != null)
            {
                double activeSum = 0;
                for (int i = 0; i < activeGrid.Columns.Count; i++)
                {
                    if (activeGrid.Columns[i].Visibility != Visibility.Visible) continue;
                    double aw = activeGrid.Columns[i].ActualWidth;
                    if (aw <= 1) aw = activeGrid.Columns[i].MinWidth;
                    activeSum += aw;
                }
                if (activeSum > maxSumCols) maxSumCols = activeSum;
            }

            Rect work = GetCurrentMonitorWorkArea();
            // Account for outer margins (12+12), DataGrid border + vertical scrollbar reserve (~42)
            double desiredWidth = Math.Max(_savedExpandedWidth, maxSumCols + 68.0);
            double minW = Math.Min(Math.Max(1040.0, _savedExpandedWidth), work.Width - 16.0);
            double maxW = Math.Max(minW, work.Width - 12.0);
            double fitted = WidgetTheme.ClampSafe(desiredWidth, minW, maxW);

            if (fitted > Width || repositionIfNeeded)
            {
                _suppressSizeTracking = true;
                try
                {
                    Width = fitted;
                    _savedExpandedWidth = fitted;
                    Left = WidgetTheme.ClampSafe(Left, work.Left + 6, work.Right - Width - 6);
                    Top = WidgetTheme.ClampSafe(Top, work.Top + 6, work.Bottom - Height - 6);
                    _savedExpandedLeft = Left;
                    _savedExpandedTop = Top;
                    _hasSavedExpandedPosition = true;
                }
                finally
                {
                    _suppressSizeTracking = false;
                }
            }
        }

        public DataGrid GetActiveTabDataGridForVerify()
        {
            return GetActiveTabDataGrid();
        }

        private DataGrid GetActiveTabDataGrid()
        {
            if (_activeTabIndex == 0) return _liveGrid;
            if (_activeTabIndex == 1) return _blockedGrid;
            if (_activeTabIndex == 2) return _loggingGrid;
            if (_activeTabIndex == 3) return _countryGrid;
            if (_activeTabIndex == 4) return _allowGrid;
            if (_activeTabIndex == 5)
            {
                if (_trafficSubViewIndex == 1 && _accessWorkspace != null)
                {
                    return _accessWorkspace.PrimaryGrid;
                }
                if (_trafficSubViewIndex == 2 && _forensicTransferPanel != null)
                {
                    return _forensicTransferPanel.TransferGrid;
                }
                if (_trafficSubViewIndex == 3 && _forensicHeatmapsWorkspace != null)
                {
                    return _forensicHeatmapsWorkspace.PrimaryGrid;
                }
                return _forensicsWorkspace != null ? _forensicsWorkspace.PrimaryGrid : null;
            }
            if (_activeTabIndex == 6) return _aboutInterfacesGrid;
            if (_activeTabIndex == 7) return _lanGrid;
            if (_activeTabIndex == 8) return _ignoredGrid;
            if (_activeTabIndex == 9) return _accessWorkspace != null ? _accessWorkspace.PrimaryGrid : null;
            if (_activeTabIndex == 10 && _settingsWorkspace != null)
            {
                if (_settingsWorkspace.ActiveSubPageIndex == 4 && _settingsWorkspace.SurfaceColorsEditor != null)
                {
                    return _settingsWorkspace.SurfaceColorsEditor.PrimaryGrid;
                }
                if (_settingsWorkspace.ActiveSubPageIndex == 6 && _settingsWorkspace.SubscriptionAdminWorkspace != null)
                {
                    return _settingsWorkspace.SubscriptionAdminWorkspace.PrimaryGrid;
                }
            }
            if (_activeTabIndex == 11) return _llmWorkspace != null ? _llmWorkspace.ActivePrimaryGrid : null;
            if (_activeTabIndex == 12) return _threatVaultWorkspace != null ? _threatVaultWorkspace.ActivePrimaryGrid : null;
            if (_activeTabIndex == 14) return _adminMainWorkspace != null ? _adminMainWorkspace.PrimaryGrid : null;
            return null;
        }

        private static void WireKpiCardDrillDown(Border card, Brush hoverBrush, string tooltip, Action onClick)
        {
            if (card == null) return;
            card.Cursor = Cursors.Hand;
            card.ToolTip = tooltip;
            card.MouseEnter += delegate
            {
                card.BorderBrush = hoverBrush ?? WidgetTheme.BrushCyan;
                card.Background = WidgetTheme.BrushCardAltBg;
            };
            card.MouseLeave += delegate
            {
                card.BorderBrush = WidgetTheme.BrushBorder;
                card.Background = WidgetTheme.BrushCardBg;
            };
            WidgetTheme.WireSafeSingleClick(card, onClick, false, true);
        }

        public void DrillDownFromKpiCard(int targetTab, string blockedDirFilter)
        {
            if (IsConsoleLockedAtAuthGate) return;
            // Clear stale search filter so drill-down never opens an unexpectedly empty tab
            if (_searchBox != null && !string.IsNullOrEmpty(_searchBox.Text))
            {
                _searchBox.Text = "";
            }

            if (targetTab == 1)
            {
                bool hasAckWatermark = _lastSnapshot != null &&
                    (!string.IsNullOrEmpty(_lastSnapshot.LastAckUtcIso) ||
                     (_lastSnapshot.Policy != null && !string.IsNullOrEmpty(_lastSnapshot.Policy.LastAckUtcIso)));
                // Show unacknowledged alerts matching the top Red Blocked pill when an Ack watermark is active;
                // otherwise show all consolidated active blocked rows.
                _showAckedBlockedHistory = !hasAckWatermark || _showcaseServiceMode;
                if (_chkShowAckedHistory != null)
                {
                    _suppressCheckEvents = true;
                    _chkShowAckedHistory.IsChecked = _showAckedBlockedHistory;
                    _suppressCheckEvents = false;
                }
                string desiredDir = string.IsNullOrEmpty(blockedDirFilter) ? "ALL" : blockedDirFilter;
                for (int i = 0; i < BlockedDirFilters.Length; i++)
                {
                    if (string.Equals(BlockedDirFilters[i], desiredDir, StringComparison.OrdinalIgnoreCase))
                    {
                        _blockedDirIdx = i;
                        break;
                    }
                }
                if (_blockedDirCycleBtn != null)
                {
                    RebuildSelectorLabel(_blockedDirCycleBtn, "Dir: " + BlockedDirFilters[_blockedDirIdx]);
                }
                if (hasAckWatermark && !_showcaseServiceMode && _lastSnapshot != null)
                {
                    long unackedNow = Math.Max(0, _lastSnapshot.UnackedBlockedOutbound) + Math.Max(0, _lastSnapshot.UnackedBlockedInbound);
                    int histCnt = _lastSnapshot.RecentBlockedEvents != null ? _lastSnapshot.RecentBlockedEvents.Count : 0;
                    if (unackedNow == 0 && histCnt > 0)
                    {
                        SetFooterNotice("0 unacknowledged blocked alerts — check \"Show Ack'd History (" + histCnt + ")\" on the bottom-right to view previous blocks.");
                    }
                }
            }
            else if (targetTab == 2)
            {
                string wantVerdict = string.Equals(blockedDirFilter, "MONITOR", StringComparison.OrdinalIgnoreCase) ? "MONITOR" : "ALL";
                _logVerdictIdx = 0;
                for (int i = 0; i < LogVerdicts.Length; i++)
                {
                    if (string.Equals(LogVerdicts[i], wantVerdict, StringComparison.OrdinalIgnoreCase))
                    {
                        _logVerdictIdx = i;
                        break;
                    }
                }
                _logDirIdx = 0;
                if (_logVerdictCycleBtn != null)
                {
                    RebuildSelectorLabel(_logVerdictCycleBtn, FormatLogVerdictButtonLabel(LogVerdicts[_logVerdictIdx]));
                }
                if (_logDirCycleBtn != null)
                {
                    RebuildSelectorLabel(_logDirCycleBtn, "Dir: " + LogDirections[_logDirIdx]);
                }
            }

            SelectTab(targetTab);
            if (targetTab == 0)
            {
                SetFooterNotice("Top Status Drill-Down: showing active live connections (cleared conflicting filters).");
            }
            else if (targetTab == 1)
            {
                SetFooterNotice(string.Format("Top Status Drill-Down: showing {0} blocked firewall events.",
                    blockedDirFilter == "OUT" ? "Outbound (OUT)" : (blockedDirFilter == "IN" ? "Inbound (IN)" : "All (Outbound + Inbound)")));
            }
            else if (targetTab == 2)
            {
                SetFooterNotice("Top Status Drill-Down: showing medium-threat Non-US / Non-Territory / Non-FVEY logged flows (cycle Verdict for All History).");
            }
            else if (targetTab == 7)
            {
                SetFooterNotice("Top Status Drill-Down: showing Local Network (LAN) & Virtual Switch peers.");
            }
            else if (targetTab == 3)
            {
                SetFooterNotice("Top Status Drill-Down: showing Region, FVEY & Disallowed TLD policy matrix.");
            }
        }

        private static Border MakeMetricCard(
            int col,
            string title,
            string initVal,
            string initSub,
            Brush valBrush,
            double valFontSize,
            out TextBlock valBlock,
            out TextBlock subBlock,
            Thickness margin)
        {
            Border card = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(9, 5, 9, 5),
                Margin = margin,
                MinHeight = 56
            };

            StackPanel sp = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            sp.Children.Add(WidgetTheme.MakeSingleLineText(title, 9.6, FontWeights.Bold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono));

            valBlock = WidgetTheme.MakeSingleLineText(initVal, valFontSize, FontWeights.Bold, valBrush, WidgetTheme.FontMono);
            valBlock.Margin = new Thickness(0, 1, 0, 1);
            sp.Children.Add(valBlock);

            subBlock = WidgetTheme.MakeSingleLineText(initSub, 9.9, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            sp.Children.Add(subBlock);

            card.Child = sp;
            Grid.SetColumn(card, col);
            return card;
        }

        public static DataGridTemplateColumn BuildDomainWithCertColumn(Action<ConnectionRecord> onViewCert)
        {
            FrameworkElementFactory gridFactory = new FrameworkElementFactory(typeof(Grid));
            gridFactory.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);

            FrameworkElementFactory colText = new FrameworkElementFactory(typeof(ColumnDefinition));
            colText.SetValue(ColumnDefinition.WidthProperty, new GridLength(1, GridUnitType.Star));
            gridFactory.AppendChild(colText);

            FrameworkElementFactory colBtn = new FrameworkElementFactory(typeof(ColumnDefinition));
            colBtn.SetValue(ColumnDefinition.WidthProperty, GridLength.Auto);
            gridFactory.AppendChild(colBtn);

            FrameworkElementFactory domainTxt = new FrameworkElementFactory(typeof(TextBlock));
            domainTxt.SetBinding(TextBlock.TextProperty, new Binding("DomainDisplay"));
            domainTxt.SetBinding(FrameworkElement.ToolTipProperty, new Binding("TlsCertDetail"));
            domainTxt.SetValue(TextBlock.FontFamilyProperty, WidgetTheme.FontMono);
            domainTxt.SetValue(TextBlock.FontSizeProperty, 11.3);
            domainTxt.SetValue(TextBlock.TextWrappingProperty, TextWrapping.Wrap);
            domainTxt.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);
            domainTxt.SetValue(FrameworkElement.MaxHeightProperty, 140.0);
            domainTxt.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            domainTxt.SetValue(FrameworkElement.MarginProperty, new Thickness(4, 0, 6, 0));
            domainTxt.SetValue(Grid.ColumnProperty, 0);
            gridFactory.AppendChild(domainTxt);

            FrameworkElementFactory certBtn = new FrameworkElementFactory(typeof(Button));
            certBtn.SetValue(Grid.ColumnProperty, 1);
            certBtn.SetValue(FrameworkElement.CursorProperty, Cursors.Hand);
            certBtn.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            certBtn.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 4, 0));
            certBtn.SetValue(Control.TemplateProperty, BuildInlineCertButtonTemplate("View Cert"));

            Binding visBind = new Binding("CanViewCert");
            visBind.Converter = new BooleanToVisibilityConverter();
            certBtn.SetBinding(UIElement.VisibilityProperty, visBind);

            certBtn.AddHandler(Button.ClickEvent, new RoutedEventHandler(delegate(object sender, RoutedEventArgs e)
            {
                e.Handled = true;
                Button b = sender as Button;
                ConnectionRecord rec = b != null ? (b.DataContext as ConnectionRecord) : null;
                if (rec != null && onViewCert != null)
                {
                    onViewCert(rec);
                }
            }));
            gridFactory.AppendChild(certBtn);

            DataTemplate cellTemplate = new DataTemplate(typeof(ConnectionRecord));
            cellTemplate.VisualTree = gridFactory;

            return new DataGridTemplateColumn
            {
                Header = "Domain",
                CellTemplate = cellTemplate,
                ClipboardContentBinding = new Binding("DomainDisplay"),
                SortMemberPath = "Domain",
                CanUserSort = true,
                Width = DataGridLength.Auto,
                MinWidth = 120
            };
        }

        public static DataGridTemplateColumn BuildCertStatusColumn(string tooltipBindingPath)
        {
            CertStatusForegroundConverter fgConv = new CertStatusForegroundConverter();
            CertStatusBackgroundConverter bgConv = new CertStatusBackgroundConverter();

            FrameworkElementFactory pill = new FrameworkElementFactory(typeof(Border));
            pill.SetValue(Border.CornerRadiusProperty, new CornerRadius(4));
            pill.SetValue(Border.BorderThicknessProperty, new Thickness(1));
            pill.SetValue(Border.PaddingProperty, new Thickness(5, 1, 5, 1));
            pill.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            pill.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);

            Binding bgBind = new Binding("CertStatus");
            bgBind.Converter = bgConv;
            pill.SetBinding(Border.BackgroundProperty, bgBind);

            Binding borderBind = new Binding("CertStatus");
            borderBind.Converter = fgConv;
            pill.SetBinding(Border.BorderBrushProperty, borderBind);

            if (!string.IsNullOrEmpty(tooltipBindingPath))
            {
                pill.SetBinding(FrameworkElement.ToolTipProperty, new Binding(tooltipBindingPath));
            }

            FrameworkElementFactory txt = new FrameworkElementFactory(typeof(TextBlock));
            txt.SetBinding(TextBlock.TextProperty, new Binding("CertStatus"));
            Binding fgBind = new Binding("CertStatus");
            fgBind.Converter = fgConv;
            txt.SetBinding(TextBlock.ForegroundProperty, fgBind);
            txt.SetValue(TextBlock.FontFamilyProperty, WidgetTheme.FontMono);
            txt.SetValue(TextBlock.FontSizeProperty, 10.5);
            txt.SetValue(TextBlock.FontWeightProperty, FontWeights.Bold);
            txt.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            txt.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            txt.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            pill.AppendChild(txt);

            DataTemplate dt = new DataTemplate();
            dt.VisualTree = pill;

            return new DataGridTemplateColumn
            {
                Header = "CERT",
                CellTemplate = dt,
                ClipboardContentBinding = new Binding("CertStatus"),
                SortMemberPath = "CertStatus",
                CanUserSort = true,
                Width = DataGridLength.Auto,
                MinWidth = 54
            };
        }

        private static ControlTemplate BuildInlineCertButtonTemplate(string label)
        {
            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "CertBd";
            bd.SetValue(Border.BackgroundProperty, WidgetTheme.BrushCyanDim);
            bd.SetValue(Border.BorderBrushProperty, WidgetTheme.BrushCyan);
            bd.SetValue(Border.BorderThicknessProperty, new Thickness(1));
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(4));
            bd.SetValue(Border.PaddingProperty, new Thickness(5, 1, 5, 1));

            FrameworkElementFactory txt = new FrameworkElementFactory(typeof(TextBlock));
            txt.SetValue(TextBlock.TextProperty, label);
            txt.SetValue(TextBlock.FontFamilyProperty, WidgetTheme.FontUi);
            txt.SetValue(TextBlock.FontSizeProperty, 10.0);
            txt.SetValue(TextBlock.FontWeightProperty, FontWeights.SemiBold);
            txt.SetValue(TextBlock.ForegroundProperty, WidgetTheme.BrushCyan);
            txt.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            txt.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            bd.AppendChild(txt);

            ControlTemplate ct = new ControlTemplate(typeof(Button));
            ct.VisualTree = bd;

            Trigger hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hover.Setters.Add(new Setter(Border.BackgroundProperty, WidgetTheme.BrushCardAltBg, "CertBd"));
            hover.Setters.Add(new Setter(Border.BorderBrushProperty, WidgetTheme.BrushSoftWhite, "CertBd"));
            ct.Triggers.Add(hover);
            ct.Seal();
            return ct;
        }

        public static DataGridTemplateColumn BuildProfileColumn()
        {
            FrameworkElementFactory txt = new FrameworkElementFactory(typeof(TextBlock));
            txt.SetBinding(TextBlock.TextProperty, new Binding("FirewallProfile"));
            txt.SetBinding(FrameworkElement.ToolTipProperty, new Binding("InterfaceTooltip"));
            txt.SetValue(TextBlock.FontFamilyProperty, WidgetTheme.FontMono);
            txt.SetValue(TextBlock.FontSizeProperty, 11.0);
            txt.SetValue(TextBlock.FontWeightProperty, FontWeights.SemiBold);
            txt.SetValue(TextBlock.ForegroundProperty, WidgetTheme.BrushCyan);
            txt.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            txt.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            txt.SetValue(FrameworkElement.MarginProperty, new Thickness(5, 0, 5, 0));

            DataTemplate dt = new DataTemplate();
            dt.VisualTree = txt;

            return new DataGridTemplateColumn
            {
                Header = "Profile",
                CellTemplate = dt,
                ClipboardContentBinding = new Binding("FirewallProfile"),
                SortMemberPath = "FirewallProfile",
                CanUserSort = true,
                Width = DataGridLength.Auto,
                MinWidth = 64
            };
        }

        public static DataGridTemplateColumn BuildVerdictStatusTextColumn(string statusBindingPath)
        {
            FrameworkElementFactory statusTxt = new FrameworkElementFactory(typeof(TextBlock));
            statusTxt.SetBinding(TextBlock.TextProperty, new Binding(statusBindingPath));
            Binding fgBind = new Binding(statusBindingPath);
            fgBind.Converter = VerdictForegroundConverter.Instance;
            statusTxt.SetBinding(TextBlock.ForegroundProperty, fgBind);
            statusTxt.SetValue(TextBlock.FontFamilyProperty, WidgetTheme.FontMono);
            statusTxt.SetValue(TextBlock.FontSizeProperty, 10.8);
            statusTxt.SetValue(TextBlock.FontWeightProperty, FontWeights.Bold);
            statusTxt.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            statusTxt.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            statusTxt.SetValue(FrameworkElement.MarginProperty, new Thickness(5, 0, 5, 0));

            DataTemplate cellTemplate = new DataTemplate { VisualTree = statusTxt };
            return new DataGridTemplateColumn
            {
                Header = "Verdict",
                CellTemplate = cellTemplate,
                ClipboardContentBinding = new Binding(statusBindingPath),
                SortMemberPath = statusBindingPath,
                CanUserSort = true,
                Width = DataGridLength.Auto,
                MinWidth = 66
            };
        }

        public static DataGridTemplateColumn BuildFirewallActionColumn(
            string statusBindingPath,
            Action<object, bool> onToggleFirewall,
            Action<object> onPauseBlock15m)
        {
            return BuildFirewallActionColumn(statusBindingPath, onToggleFirewall, onPauseBlock15m, null);
        }

        public static DataGridTemplateColumn BuildFirewallActionColumn(
            string statusBindingPath,
            Action<object, bool> onToggleFirewall,
            Action<object> onPauseBlock15m,
            Action<object> onIgnoreNoise)
        {
            FrameworkElementFactory rowStack = new FrameworkElementFactory(typeof(StackPanel));
            rowStack.SetValue(StackPanel.OrientationProperty, Orientation.Horizontal);
            rowStack.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);

            FrameworkElementFactory statusTxt = new FrameworkElementFactory(typeof(TextBlock));
            statusTxt.SetBinding(TextBlock.TextProperty, new Binding(statusBindingPath));
            Binding fgBind = new Binding(statusBindingPath);
            fgBind.Converter = VerdictForegroundConverter.Instance;
            statusTxt.SetBinding(TextBlock.ForegroundProperty, fgBind);
            statusTxt.SetValue(TextBlock.FontFamilyProperty, WidgetTheme.FontMono);
            statusTxt.SetValue(TextBlock.FontSizeProperty, 10.8);
            statusTxt.SetValue(TextBlock.FontWeightProperty, FontWeights.SemiBold);
            statusTxt.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            statusTxt.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            statusTxt.SetValue(FrameworkElement.MarginProperty, new Thickness(4, 0, 7, 0));
            rowStack.AppendChild(statusTxt);

            BooleanToVisibilityConverter boolToVis = new BooleanToVisibilityConverter();

            // Crimson "Block" button (shown when connection is currently ALLOWED)
            FrameworkElementFactory blockBtn = new FrameworkElementFactory(typeof(Button));
            blockBtn.SetValue(FrameworkElement.CursorProperty, Cursors.Hand);
            blockBtn.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            blockBtn.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 4, 0));
            blockBtn.SetValue(Control.TemplateProperty, BuildInlineColoredButtonTemplate("Block", WidgetTheme.BrushCrimson, WidgetTheme.BrushCrimsonDim));
            Binding showBlockBind = new Binding("ShowBlockButton");
            showBlockBind.Converter = boolToVis;
            blockBtn.SetBinding(UIElement.VisibilityProperty, showBlockBind);
            blockBtn.AddHandler(Button.ClickEvent, new RoutedEventHandler(delegate(object sender, RoutedEventArgs e)
            {
                e.Handled = true;
                Button b = sender as Button;
                if (b != null && b.DataContext != null && onToggleFirewall != null)
                {
                    onToggleFirewall(b.DataContext, true);
                }
            }));
            rowStack.AppendChild(blockBtn);

            // Emerald "Allow" button (shown when connection is currently BLOCKED / MONITOR)
            FrameworkElementFactory allowBtn = new FrameworkElementFactory(typeof(Button));
            allowBtn.SetValue(FrameworkElement.CursorProperty, Cursors.Hand);
            allowBtn.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            allowBtn.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 4, 0));
            allowBtn.SetValue(Control.TemplateProperty, BuildInlineColoredButtonTemplate("Allow", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim));
            Binding showAllowBind = new Binding("ShowAllowButton");
            showAllowBind.Converter = boolToVis;
            allowBtn.SetBinding(UIElement.VisibilityProperty, showAllowBind);
            allowBtn.AddHandler(Button.ClickEvent, new RoutedEventHandler(delegate(object sender, RoutedEventArgs e)
            {
                e.Handled = true;
                Button b = sender as Button;
                if (b != null && b.DataContext != null && onToggleFirewall != null)
                {
                    onToggleFirewall(b.DataContext, false);
                }
            }));
            rowStack.AppendChild(allowBtn);

            // Amber "Pause Block 15m" button right of "Allow" on the Blocked tab!
            if (onPauseBlock15m != null)
            {
                FrameworkElementFactory pauseBtn = new FrameworkElementFactory(typeof(Button));
                pauseBtn.SetValue(FrameworkElement.CursorProperty, Cursors.Hand);
                pauseBtn.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
                pauseBtn.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 4, 0));
                pauseBtn.SetValue(Control.TemplateProperty, BuildInlineColoredButtonTemplate("Pause Block 15m", WidgetTheme.BrushAmber, WidgetTheme.BrushAmberDim));
                Binding showPauseBind = new Binding("ShowAllowButton");
                showPauseBind.Converter = boolToVis;
                pauseBtn.SetBinding(UIElement.VisibilityProperty, showPauseBind);
                pauseBtn.AddHandler(Button.ClickEvent, new RoutedEventHandler(delegate(object sender, RoutedEventArgs e)
                {
                    e.Handled = true;
                    Button b = sender as Button;
                    if (b != null && b.DataContext != null)
                    {
                        onPauseBlock15m(b.DataContext);
                    }
                }));
                rowStack.AppendChild(pauseBtn);
            }

            // 1-Click "Ignore" UI noise suppression button (mutes UI clutter & unread badges while keeping 100% WFP + disk logging active)
            if (onIgnoreNoise != null)
            {
                FrameworkElementFactory igBtn = new FrameworkElementFactory(typeof(Button));
                igBtn.SetValue(FrameworkElement.CursorProperty, Cursors.Hand);
                igBtn.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
                igBtn.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 4, 0));
                igBtn.SetValue(FrameworkElement.ToolTipProperty, "1-Click Ignore: mute UI clutter & unread counters for this target while keeping 100% of Kernel WFP enforcement & disk audit logs active");
                igBtn.SetValue(Control.TemplateProperty, BuildInlineColoredButtonTemplate("Ignore", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushInputBg));
                igBtn.AddHandler(Button.ClickEvent, new RoutedEventHandler(delegate(object sender, RoutedEventArgs e)
                {
                    e.Handled = true;
                    Button b = sender as Button;
                    if (b != null && b.DataContext != null)
                    {
                        onIgnoreNoise(b.DataContext);
                    }
                }));
                rowStack.AppendChild(igBtn);
            }

            DataTemplate cellTemplate = new DataTemplate();
            cellTemplate.VisualTree = rowStack;

            return new DataGridTemplateColumn
            {
                Header = "Firewall",
                CellTemplate = cellTemplate,
                ClipboardContentBinding = new Binding(statusBindingPath),
                SortMemberPath = statusBindingPath,
                CanUserSort = true,
                Width = DataGridLength.Auto,
                MinWidth = onPauseBlock15m != null ? (onIgnoreNoise != null ? 255 : 210) : (onIgnoreNoise != null ? 160 : 112)
            };
        }

        private static ControlTemplate BuildInlineColoredButtonTemplate(string label, Brush accentFg, Brush bgFill)
        {
            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "FwBd";
            bd.SetValue(Border.BackgroundProperty, bgFill);
            bd.SetValue(Border.BorderBrushProperty, accentFg);
            bd.SetValue(Border.BorderThicknessProperty, new Thickness(1));
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(4));
            bd.SetValue(Border.PaddingProperty, new Thickness(6, 1.5, 6, 1.5));

            FrameworkElementFactory txt = new FrameworkElementFactory(typeof(TextBlock));
            txt.SetValue(TextBlock.TextProperty, label);
            txt.SetValue(TextBlock.FontFamilyProperty, WidgetTheme.FontUi);
            txt.SetValue(TextBlock.FontSizeProperty, 10.5);
            txt.SetValue(TextBlock.FontWeightProperty, FontWeights.Bold);
            txt.SetValue(TextBlock.ForegroundProperty, accentFg);
            txt.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            txt.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            bd.AppendChild(txt);

            ControlTemplate ct = new ControlTemplate(typeof(Button));
            ct.VisualTree = bd;

            Trigger hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hover.Setters.Add(new Setter(Border.BackgroundProperty, WidgetTheme.BrushCardAltBg, "FwBd"));
            hover.Setters.Add(new Setter(Border.BorderBrushProperty, WidgetTheme.BrushSoftWhite, "FwBd"));
            ct.Triggers.Add(hover);
            ct.Seal();
            return ct;
        }

        private void OpenQuickBlockWindow(string seedText)
        {
            Window ownerWin = IsVisible && WindowState != WindowState.Minimized ? this : null;
            QuickBlockDialog qbDlg = new QuickBlockDialog(ownerWin, seedText);
            if (qbDlg.ShowDialog() == true && !string.IsNullOrEmpty(qbDlg.TargetValue))
            {
                ExecuteQuickBlockTarget(qbDlg.TargetValue, qbDlg.DurationMinutes);
            }
        }

        private void OnQuickBlockClicked()
        {
            if (IsConsoleLockedAtAuthGate) return;
            string raw = (_quickBlockBox.Text ?? "").Trim();
            if (string.IsNullOrEmpty(raw))
            {
                OpenQuickBlockWindow("");
                return;
            }

            string kind;
            string cleanVal;
            string err;
            if (!NetworkRuleMatcher.ClassifyQuickBlockInput(raw, out kind, out cleanVal, out err))
            {
                OpenQuickBlockWindow(raw);
                return;
            }

            ExecuteQuickBlockTarget(raw, 0);
        }

        private void ExecuteQuickBlockTarget(string rawTarget, int durationMinutes)
        {
            string kind;
            string cleanVal;
            string err;
            if (!NetworkRuleMatcher.ClassifyQuickBlockInput(rawTarget, out kind, out cleanVal, out err))
            {
                SetFooterNotice(err);
                return;
            }

            SendMutatingCommandWithAdminPrompt(
                string.Format("Quick Block {0}: {1}", kind, cleanVal),
                new IpcRequest
                {
                    Command = "ADD_QUICK_BLOCK",
                    Value = rawTarget,
                    Minutes = durationMinutes
                },
                delegate(IpcResponse r)
                {
                    if (r != null)
                    {
                        if (r.Snapshot != null) _lastSnapshot = r.Snapshot;
                        ApplySnapshotToUi();
                        if (_activeTabIndex == 2) ExecuteLogScan();

                        if (r.Ok)
                        {
                            _quickBlockBox.Text = "";
                            if (r.NeedsElevation)
                            {
                                RunElevatedFirewallHelperAsync("block", cleanVal, "", "QuickBlock");
                            }
                            else if (!string.IsNullOrEmpty(r.Message))
                            {
                                SetFooterNotice(r.Message);
                            }
                        }
                        else if (!string.IsNullOrEmpty(r.Message))
                        {
                            SetFooterNotice(r.Message);
                        }
                    }
                },
                null);
        }

        public void HandleConnectionFirewallToggle(object rowItem, bool blockConnection)
        {
            string remoteIp = null;
            string domain = null;
            string procDisplay = null;

            ConnectionRecord conn = rowItem as ConnectionRecord;
            if (conn != null)
            {
                remoteIp = conn.RemoteIp;
                domain = conn.Domain;
                procDisplay = conn.ProcessDisplay;
            }
            else
            {
                FirewallEventRecord ev = rowItem as FirewallEventRecord;
                if (ev != null)
                {
                    remoteIp = ev.RemoteIp;
                    domain = ev.Domain;
                    procDisplay = ev.ProcessDisplay;
                }
                else
                {
                    LanPeerRecord lp = rowItem as LanPeerRecord;
                    if (lp != null)
                    {
                        remoteIp = lp.PeerIp;
                        domain = "";
                        procDisplay = (lp.ProcessSummary == "—") ? "" : lp.ProcessSummary;
                    }
                }
            }

            if (string.IsNullOrEmpty(remoteIp))
            {
                SetFooterNotice("Connection row does not have a valid remote IP address.");
                return;
            }

            SendMutatingCommandWithAdminPrompt(
                string.Format("{0} endpoint {1}", blockConnection ? "Block" : "Allow", remoteIp),
                new IpcRequest
                {
                    Command = "SET_CONNECTION_FIREWALL",
                    Key = remoteIp,
                    Value = domain ?? "",
                    Extra = procDisplay ?? "",
                    BoolFlag = blockConnection
                },
                delegate(IpcResponse resp)
                {
                    if (resp != null)
                    {
                        if (resp.Snapshot != null) _lastSnapshot = resp.Snapshot;
                        ApplySnapshotToUi();
                        if (_activeTabIndex == 2) ExecuteLogScan();

                        if (resp.NeedsElevation)
                        {
                            SetFooterNotice(string.Format("Requesting Windows Firewall elevation to {0} {1}...",
                                blockConnection ? "BLOCK" : "ALLOW", remoteIp));
                            RunElevatedFirewallHelperAsync(blockConnection ? "block" : "allow", remoteIp, domain, procDisplay);
                        }
                        else if (!string.IsNullOrEmpty(resp.Message))
                        {
                            SetFooterNotice(resp.Message);
                        }
                    }
                },
                null);
        }

        public void HandlePauseBlocked15Minutes(object rowItem)
        {
            FirewallEventRecord ev = rowItem as FirewallEventRecord;
            string remoteIp = ev != null ? ev.RemoteIp : null;
            string domain = ev != null ? ev.Domain : null;
            string procDisplay = ev != null ? ev.ProcessDisplay : null;

            if (ev == null)
            {
                ConnectionRecord conn = rowItem as ConnectionRecord;
                if (conn != null)
                {
                    remoteIp = conn.RemoteIp;
                    domain = conn.Domain;
                    procDisplay = conn.ProcessDisplay;
                }
                else
                {
                    LanPeerRecord lp = rowItem as LanPeerRecord;
                    if (lp != null)
                    {
                        remoteIp = lp.PeerIp;
                        domain = "";
                        procDisplay = (lp.ProcessSummary == "—") ? "" : lp.ProcessSummary;
                    }
                }
            }

            string targetDesc = !string.IsNullOrEmpty(domain) && domain != "—" ? domain : remoteIp;
            SendMutatingCommandWithAdminPrompt(
                "Pause block for 15 minutes (" + targetDesc + ")",
                new IpcRequest
                {
                    Command = "PAUSE_BLOCK_15M",
                    Key = remoteIp ?? "",
                    Value = domain ?? "",
                    Extra = procDisplay ?? ""
                },
                delegate(IpcResponse resp)
                {
                    if (resp != null)
                    {
                        if (resp.Snapshot != null) _lastSnapshot = resp.Snapshot;
                        ApplySnapshotToUi();
                        if (resp.NeedsElevation && !string.IsNullOrEmpty(remoteIp))
                        {
                            RunElevatedFirewallHelperAsync("remove", remoteIp, null, null);
                        }
                        if (!string.IsNullOrEmpty(resp.Message))
                        {
                            SetFooterNotice(resp.Message);
                        }
                    }
                },
                null);
        }

        private void RunElevatedFirewallHelperAsync(string mode, string remoteIp, string domain, string procDisplay)
        {
            string cleanMode = (mode ?? "").Trim().ToLowerInvariant();
            if (cleanMode != "lockdown-on" && cleanMode != "lockdown-off" &&
                cleanMode != "clear" && cleanMode != "remove" &&
                cleanMode != "block" && cleanMode != "allow")
            {
                return;
            }

            string exePath = System.Reflection.Assembly.GetExecutingAssembly().Location;
            string args = string.IsNullOrEmpty(remoteIp)
                ? ("--apply-fw-rule " + cleanMode)
                : string.Format("--apply-fw-rule {0} {1} {2} {3}",
                    cleanMode,
                    InputSecurityGuard.EscapeWin32ArgToken(remoteIp, InputSecurityGuard.MaxUiTargetLength),
                    InputSecurityGuard.EscapeWin32ArgToken(domain ?? "", InputSecurityGuard.MaxDomainLength),
                    InputSecurityGuard.EscapeWin32ArgToken(procDisplay ?? "", InputSecurityGuard.MaxUiTargetLength));

            System.Threading.ThreadPool.QueueUserWorkItem(delegate
            {
                bool ok = false;
                TelemetrySnapshot postElevSnap = null;
                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo
                    {
                        FileName = exePath,
                        Arguments = args,
                        Verb = "runas",
                        UseShellExecute = true,
                        WindowStyle = ProcessWindowStyle.Hidden
                    };
                    using (Process p = Process.Start(psi))
                    {
                        if (p != null)
                        {
                            p.WaitForExit(60000);
                            ok = (p.HasExited && p.ExitCode == 0);
                        }
                    }
                    if (ok)
                    {
                        _lastServiceReconnectProbeUtc = DateTime.MinValue;
                        IpcResponse freshProbe = SendBackendCommand(new IpcRequest { Command = "GET_SNAPSHOT" });
                        if (freshProbe != null && freshProbe.Ok && freshProbe.Snapshot != null)
                        {
                            postElevSnap = freshProbe.Snapshot;
                        }
                    }
                }
                catch
                {
                    ok = false;
                }

                Dispatcher.BeginInvoke(new Action(delegate
                {
                    bool isLockdownToggle = string.Equals(mode, "lockdown-on", StringComparison.OrdinalIgnoreCase) ||
                                            string.Equals(mode, "lockdown-off", StringComparison.OrdinalIgnoreCase);
                    bool targetLockdownState = string.Equals(mode, "lockdown-on", StringComparison.OrdinalIgnoreCase);
                    if (ok && isLockdownToggle)
                    {
                        _localLockdownOverrideActive = targetLockdownState;
                        _localLockdownOverrideSinceUtcIso = targetLockdownState ? DateTime.UtcNow.ToString("o") : null;
                        if (postElevSnap != null)
                        {
                            postElevSnap.EmergencyLockdownActive = targetLockdownState;
                            if (postElevSnap.Policy != null) postElevSnap.Policy.EmergencyLockdownActive = targetLockdownState;
                        }
                        else if (_lastSnapshot != null)
                        {
                            _lastSnapshot.EmergencyLockdownActive = targetLockdownState;
                            _lastSnapshot.EmergencyLockdownSinceUtcIso = _localLockdownOverrideSinceUtcIso;
                            if (_lastSnapshot.Policy != null) _lastSnapshot.Policy.EmergencyLockdownActive = targetLockdownState;
                        }
                    }
                    if (postElevSnap != null)
                    {
                        if (string.Equals(postElevSnap.ServerVersion ?? "", AppConstants.Version, StringComparison.Ordinal))
                        {
                            _localLockdownOverrideActive = false;
                        }
                        _lastSnapshot = postElevSnap;
                        ApplySnapshotToUi();
                    }
                    else
                    {
                        if (ok && isLockdownToggle)
                        {
                            ApplySnapshotToUi();
                        }
                        RefreshUiFromBackend();
                    }
                    if (_activeTabIndex == 2) ExecuteLogScan();
                    if (ok)
                    {
                        if (string.Equals(mode, "lockdown-on", StringComparison.OrdinalIgnoreCase))
                        {
                            SetFooterNotice("EMERGENCY NETWORK LOCKDOWN ENGAGED — All external Windows Firewall & Kernel WFP traffic stopped.");
                        }
                        else if (string.Equals(mode, "lockdown-off", StringComparison.OrdinalIgnoreCase))
                        {
                            SetFooterNotice("Emergency Network Lockdown lifted — Normal Windows Firewall & Kernel WFP policy restored.");
                        }
                        else
                        {
                            SetFooterNotice(string.IsNullOrEmpty(remoteIp)
                                ? "Synchronized rules with Windows Defender Firewall."
                                : string.Format("Windows Defender Firewall {0} rule active for {1}.", mode.ToUpperInvariant(), remoteIp));
                        }
                    }
                    else if (string.Equals(mode, "lockdown-on", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(mode, "lockdown-off", StringComparison.OrdinalIgnoreCase))
                    {
                        SetFooterNotice("Emergency Firewall Lockdown prompt cancelled — current firewall state unchanged.");
                    }
                    else
                    {
                        SetFooterNotice("Policy saved in WinSecurePC.");
                    }
                }));
            });
        }

        private void OnEmergencyStopResumeClicked()
        {
            bool currentlyLocked = _lastSnapshot != null &&
                (_lastSnapshot.EmergencyLockdownActive || (_lastSnapshot.Policy != null && _lastSnapshot.Policy.EmergencyLockdownActive));
            RequestToggleEmergencyLockdown(!currentlyLocked);
        }

        public void RequestToggleEmergencyLockdown(bool engageLockdown)
        {
            // Both STOP TRAFFIC and RESUME TRAFFIC require Administrator verification via native Windows OS UAC (consent.exe)
            if (!AdminPrivilegeGuard.IsCurrentProcessElevated())
            {
                SetFooterNotice(engageLockdown
                    ? "Verify Windows UAC to engage STOP TRAFFIC Emergency Network Lockdown..."
                    : "Verify Windows UAC to resume normal network traffic...");
                RunElevatedFirewallHelperAsync(engageLockdown ? "lockdown-on" : "lockdown-off", null, null, null);
                return;
            }

            SendMutatingCommandWithAdminPrompt(
                engageLockdown
                    ? "STOP TRAFFIC — Block all network traffic and lock down Windows Firewall & Kernel WFP"
                    : "RESUME TRAFFIC — Lift Emergency Firewall Lockdown",
                new IpcRequest
                {
                    Command = "SET_EMERGENCY_LOCKDOWN",
                    BoolFlag = engageLockdown
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.Snapshot != null)
                    {
                        _lastSnapshot = r.Snapshot;
                    }
                    ApplySnapshotToUi();
                    if (r != null && r.NeedsElevation)
                    {
                        RunElevatedFirewallHelperAsync(engageLockdown ? "lockdown-on" : "lockdown-off", null, null, null);
                    }
                    else if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        public void OpenForensicDataTransferHistory()
        {
            if (IsConsoleLockedAtAuthGate) return;
            if (!IsLicenseTierAllowedInUi(2))
            {
                if (_lastSnapshot != null)
                {
                    SetFooterNotice(string.Format(
                        "Active Interface Total ({0}): {1} (Downloaded: {2} · Uploaded: {3})",
                        !string.IsNullOrEmpty(_lastSnapshot.ActiveInterfaceName) ? _lastSnapshot.ActiveInterfaceName : "NIC",
                        !string.IsNullOrEmpty(_lastSnapshot.ActiveInterfaceTotalText) ? _lastSnapshot.ActiveInterfaceTotalText : "0 B",
                        ForensicTransferStore.FormatByteSize(_lastSnapshot.ActiveInterfaceRxBytes),
                        ForensicTransferStore.FormatByteSize(_lastSnapshot.ActiveInterfaceTxBytes)));
                }
                return;
            }
            SelectTab(5);
            SwitchTrafficAnalysisSubView(2, true);
        }

        public void OpenForensicDataTransferHistoryForInterface(string interfaceName)
        {
            if (!IsLicenseTierAllowedInUi(2)) return;
            SelectTab(5);
            SwitchTrafficAnalysisSubView(2, false);
            if (_forensicTransferPanel != null)
            {
                _forensicTransferPanel.SelectInterfaceFilterAndQuery(interfaceName);
            }
        }

        private void PersistExpandedWindowBoundsToUserSettings()
        {
            try
            {
                if (_suppressOsTrayIcons || _savedExpandedWidth < 1040 || _savedExpandedHeight < 520) return;
                double w = Math.Round(_savedExpandedWidth);
                double h = Math.Round(_savedExpandedHeight);
                UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                {
                    s.SavedWindowWidth = w;
                    s.SavedWindowHeight = h;
                }, false);
            }
            catch { }
        }

        private void ApplyAppFontScalingNow()
        {
            double appPx = UserDisplaySettings.Current.AppFontSize;
            if (_expContentHost != null)
            {
                WidgetTheme.ApplyAppFontSizeToSubtree(_expContentHost, appPx);
            }
            if (_expFooterBorder != null)
            {
                WidgetTheme.ApplyAppFontSizeToSubtree(_expFooterBorder, appPx);
            }
            if (_nicDropdownBackdrop != null)
            {
                WidgetTheme.ApplyAppFontSizeToSubtree(_nicDropdownBackdrop, appPx);
            }
        }

        private void ApplyColorBrightnessNow()
        {
            WidgetTheme.RebuildPaletteForSettings(UserDisplaySettings.Current);
            Background = WidgetTheme.BrushWindowBg;

            if (_outerBorder != null)
            {
                WidgetTheme.ApplyZoneBrushes(_outerBorder, BrightnessZone.MainDashboard, _headerBorder, _bannerRoot);
            }
            if (_tabPanels != null)
            {
                for (int i = 0; i < _tabPanels.Length; i++)
                {
                    if (_tabPanels[i] != null)
                    {
                        WidgetTheme.ApplyZoneBrushes(_tabPanels[i], BrightnessZone.MainDashboard);
                    }
                }
            }
            if (_forensicsWorkspace != null)
            {
                WidgetTheme.ApplyZoneBrushes(_forensicsWorkspace, BrightnessZone.MainDashboard);
            }
            if (_forensicTransferPanel != null)
            {
                WidgetTheme.ApplyZoneBrushes(_forensicTransferPanel, BrightnessZone.MainDashboard);
            }
            if (_accessWorkspace != null)
            {
                WidgetTheme.ApplyZoneBrushes(_accessWorkspace, BrightnessZone.MainDashboard);
            }
            if (_settingsWorkspace != null)
            {
                WidgetTheme.ApplyZoneBrushes(_settingsWorkspace, BrightnessZone.MainDashboard);
            }
            if (_llmWorkspace != null)
            {
                WidgetTheme.ApplyZoneBrushes(_llmWorkspace, BrightnessZone.MainDashboard);
            }
            if (_forensicHeatmapsWorkspace != null)
            {
                WidgetTheme.ApplyZoneBrushes(_forensicHeatmapsWorkspace, BrightnessZone.MainDashboard);
            }
            if (_threatVaultWorkspace != null)
            {
                WidgetTheme.ApplyZoneBrushes(_threatVaultWorkspace, BrightnessZone.MainDashboard);
            }
            if (_warmachineBottomBanner != null)
            {
                _warmachineBottomBanner.SyncThemeVisuals();
            }
            if (_nicDropdownBackdrop != null)
            {
                WidgetTheme.ApplyZoneBrushes(_nicDropdownBackdrop, BrightnessZone.MainDashboard);
            }
            if (_headerBorder != null)
            {
                WidgetTheme.ApplyZoneBrushes(_headerBorder, BrightnessZone.TopBanner);
            }
            if (_bannerRoot != null)
            {
                WidgetTheme.ApplyZoneBrushes(_bannerRoot, BrightnessZone.MinimizedBanner);
            }
            try
            {
                foreach (Window owned in OwnedWindows)
                {
                    if (owned != null)
                    {
                        WidgetTheme.ApplyZoneBrushes(owned, BrightnessZone.MainDashboard);
                    }
                }
            }
            catch { }

            SelectTab(_activeTabIndex);
            if (_headerBorder != null)
            {
                WidgetTheme.ApplyZoneBrushes(_headerBorder, BrightnessZone.TopBanner);
            }
            if (_bannerRoot != null)
            {
                WidgetTheme.ApplyZoneBrushes(_bannerRoot, BrightnessZone.MinimizedBanner);
            }
        }

        private int _infraRefreshQueued;

        private void OnDomainInfrastructureCacheUpdated()
        {
            if (System.Threading.Interlocked.CompareExchange(ref _infraRefreshQueued, 1, 0) != 0) return;
            Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(delegate
            {
                System.Threading.Interlocked.Exchange(ref _infraRefreshQueued, 0);
                if (_forceExit || _pauseLiveTables) return;
                try
                {
                    for (int i = 0; i < _liveRows.Count; i++)
                    {
                        if (_liveRows[i] != null) _liveRows[i].NotifyDomainInfrastructureUpdated();
                    }
                    if (_blockedGrid != null && _activeTabIndex == 1) _blockedGrid.Items.Refresh();
                    if (_loggingGrid != null && _activeTabIndex == 2) _loggingGrid.Items.Refresh();
                    if (_lanGrid != null && _activeTabIndex == 7) _lanGrid.Items.Refresh();
                    if (_executiveDashboardWorkspace != null) _executiveDashboardWorkspace.OnDomainInfrastructureCacheUpdated();
                    if (_forensicHeatmapsWorkspace != null) _forensicHeatmapsWorkspace.OnDomainInfrastructureCacheUpdated();
                    if (_forensicsWorkspace != null) _forensicsWorkspace.OnDomainInfrastructureCacheUpdated();
                }
                catch { }
            }));
        }

        public void RunDomainInfrastructureCheck(string domain, string remoteIp, string countryCode, Window modalOwner)
        {
            Window ownerWin = (modalOwner != null && modalOwner.IsVisible) ? modalOwner : (IsVisible ? this : null);
            DomainInfrastructureWindow win = new DomainInfrastructureWindow(ownerWin, domain, remoteIp, countryCode);
            win.Show();
            win.Activate();
        }

        private void HandleInlineWhoisClicked(object rowObj, bool isSourceColumn)
        {
            string rawEndpoint = null;
            string remoteIp = null;
            string domain = null;
            string countryCode = null;

            ConnectionRecord conn = rowObj as ConnectionRecord;
            if (conn != null)
            {
                rawEndpoint = isSourceColumn ? conn.SourceEndpoint : conn.DestinationEndpoint;
                remoteIp = conn.RemoteIp;
                domain = conn.Domain;
                countryCode = conn.CountryCode;
            }
            else
            {
                FirewallEventRecord fw = rowObj as FirewallEventRecord;
                if (fw != null)
                {
                    rawEndpoint = isSourceColumn ? fw.SourceEndpoint : fw.DestinationEndpoint;
                    remoteIp = fw.RemoteIp;
                    domain = fw.Domain;
                    countryCode = fw.CountryCode;
                }
            }

            string canonicalIp;
            string url;
            if (WhoisLookupHelper.TryBuildWhoisLookupUrl(rawEndpoint, remoteIp, countryCode, out canonicalIp, out url))
            {
                RunDomainInfrastructureCheck(domain, canonicalIp, countryCode, this);
                SetFooterNotice("Opened 3-Layer Domain, Authoritative DNS & Web Hosting Infrastructure for " + (!string.IsNullOrEmpty(domain) && domain != "—" ? (domain + " (" + canonicalIp + ")") : canonicalIp));
            }
            else if (!string.IsNullOrEmpty(domain) && domain != "—")
            {
                RunDomainInfrastructureCheck(domain, remoteIp, countryCode, this);
            }
        }

        private void OnSurfaceColorsFastChanged()
        {
            if (_surfaceColorFastRefreshQueued) return;
            _surfaceColorFastRefreshQueued = true;

            Dispatcher.BeginInvoke(DispatcherPriority.Render, new Action(delegate
            {
                _surfaceColorFastRefreshQueued = false;
                try
                {
                    if (_mainNavBarBorder != null)
                    {
                        SurfaceThemePalette.ApplyTabBannerStrip(_mainNavBarBorder, "banner.main_tabs");
                    }
                    if (_topSubNavBannerBorder != null)
                    {
                        SurfaceThemePalette.ApplyTabBannerStrip(_topSubNavBannerBorder, "banner.sub_tabs");
                    }
                    if (_tabButtons != null)
                    {
                        ApplyLeftSidebarSectionStyles();
                        if (_liveAiAvatarDock != null) _liveAiAvatarDock.RefreshSurfaceColors();
                    }

                    if (_activeTabIndex == 10 && _settingsWorkspace != null)
                    {
                        _settingsWorkspace.RefreshSurfaceColorsFast();
                    }
                    else if (_activeTabIndex == 5)
                    {
                        if (_forensicsSubNavBorder != null)
                        {
                            SurfaceThemePalette.ApplyTabBannerStrip(_forensicsSubNavBorder, "banner.sub_tabs");
                        }
                        if (_trafficSubTabBtns != null)
                        {
                            for (int i = 0; i < _trafficSubTabBtns.Length; i++)
                            {
                                Button b = _trafficSubTabBtns[i];
                                if (b == null) continue;
                                bool active = (i == _trafficSubViewIndex);
                                string subKey = SurfaceColorCatalog.GetForensicsSubTabSurfaceKey(i);
                                SurfaceThemePalette.StyleNavigationTabButton(b, subKey, active, true);
                                if (active && _trafficSubViewBorders != null && i < _trafficSubViewBorders.Length && _trafficSubViewBorders[i] != null)
                                {
                                    SurfaceThemePalette.ApplyShadedSurfaceToContainer(_trafficSubViewBorders[i], _trafficSubViewBorders[i], subKey);
                                }
                            }
                        }
                        if (_trafficSubViewIndex == 3 && _forensicHeatmapsWorkspace != null)
                        {
                            _forensicHeatmapsWorkspace.RefreshSurfaceColorsFast();
                        }
                        else if (_trafficSubViewIndex == 1 && _accessWorkspace != null)
                        {
                            _accessWorkspace.SyncDockSectionButtonsVisual();
                        }
                    }
                    else if (_activeTabIndex == 11 && _llmWorkspace != null)
                    {
                        _llmWorkspace.SwitchSubPage(_llmWorkspace.ActiveSubPageIndex);
                    }
                    else if (_activeTabIndex == 12 && _threatVaultWorkspace != null)
                    {
                        _threatVaultWorkspace.SwitchSubPage(_threatVaultWorkspace.ActiveSubPageIndex);
                    }

                    if (_cardDeckFrontBorder != null && _tabPanels != null && _activeTabIndex >= 0 && _activeTabIndex < _tabPanels.Length)
                    {
                        SyncUnifiedTopSubTabsBar();
                    }
                }
                catch { }
            }));
        }

        private void OnUserDisplaySettingsChanged()
        {
            Dispatcher.BeginInvoke(new Action(delegate
            {
                try
                {
                    ApplyColorBrightnessNow();
                    ApplyLeftSidebarSectionStyles();
                    ApplyAppFontScalingNow();

                    for (int i = 0; i < _liveRows.Count; i++)
                    {
                        if (_liveRows[i] != null) _liveRows[i].NotifyTimestampFormatChanged();
                    }
                    if (_liveGrid != null) _liveGrid.Items.Refresh();
                    if (_blockedGrid != null) _blockedGrid.Items.Refresh();
                    if (_loggingGrid != null) _loggingGrid.Items.Refresh();
                    if (_ignoredGrid != null) _ignoredGrid.Items.Refresh();
                    if (_lanGrid != null) _lanGrid.Items.Refresh();

                    string tzHint = UserDisplaySettings.Current.UseLocalTimezone ? "Local Time" : "Zulu / UTC";
                    string pat = UserDisplaySettings.Current.DateFormatPattern;
                    if (_logFromBox != null)
                    {
                        _logFromBox.ToolTip = "Start Date & Specific Time (" + tzHint + ", e.g. " + pat + " HH:mm:ss)";
                    }
                    if (_logToBox != null)
                    {
                        _logToBox.ToolTip = "End Date & Specific Time (" + tzHint + ", e.g. " + pat + " HH:mm:ss)";
                    }

                    if (_lastSnapshot != null)
                    {
                        SyncEmergencyLockdownVisualState(_lastSnapshot);
                    }
                }
                catch { }
            }));
        }

        public void OpenCertificateInspector(ConnectionRecord rec)
        {
            OpenCertificateInspector(rec, null);
        }

        public CertificateDetailsWindow OpenCertificateInspector(ConnectionRecord rec, TlsCertInspectionReport preloadedReport)
        {
            if (rec == null) return null;
            Func<IpcRequest, IpcResponse> ipcBridge = delegate(IpcRequest req)
            {
                IpcResponse resp = SendBackendCommand(req);
                if (resp != null && resp.Snapshot != null)
                {
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        _lastSnapshot = resp.Snapshot;
                        ApplySnapshotToUi();
                    }));
                }
                return resp;
            };

            Window ownerWin = IsVisible ? this : null;
            CertificateDetailsWindow win = new CertificateDetailsWindow(
                ownerWin,
                ipcBridge,
                rec.Domain,
                rec.ProcessDisplay,
                rec.RemoteIp,
                rec.RemotePort,
                preloadedReport);
            win.Show();
            win.Activate();
            return win;
        }

        // ============================================================================================
        // CENTRALIZED MULTI-ROW FIREWALL TABLE HELPERS (CHECK ALL / REMOVE ALL + LOCKED CENTERED BARS)
        // ============================================================================================

        public DataGrid LiveConnectionsGrid { get { return _liveGrid; } }
        public DataGrid BlockedEventsGrid { get { return _blockedGrid; } }
        public DataGrid LoggingResultsGrid { get { return _loggingGrid; } }
        public DataGrid LocalLanGrid { get { return _lanGrid; } }
        public Border LiveTopActionStrip { get { return _liveTopActionStrip; } }
        public Border BlockedTopActionStrip { get { return _blockedTopActionStrip; } }
        public Border LoggingTopActionStrip { get { return _loggingTopActionStrip; } }
        public Border LanTopActionStrip { get { return _lanTopActionStrip; } }
        public StackPanel TopInlineToolbarGroup { get { return _topInlineToolbarGroup; } }
        public Button[] MainSidebarTabButtons { get { return _tabButtons; } }
        public StackPanel BottomMainSidebarStrip { get { return _bottomMainTabStrip; } }
        public Border[] LeftSidebarSectionBordersForVerify { get { return _leftSidebarSectionBorders; } }
        public Border[] SidebarDividerLinesForVerify { get { return _sidebarDividerLines; } }

        public static int GetLeftSidebarSectionForMainTab(int tabIndex)
        {
            switch (tabIndex)
            {
                case 3:  // Policies
                case 5:  // Forensics
                case 12: // Threat Vault
                case 11: // LLM
                    return 1; // Section 2 (Middle)
                case 14: // Admin
                case 10: // Settings
                case 6:  // About
                    return 2; // Section 3 (Bottom)
                default:
                    return 0; // Section 1 (Top: Dashboard, Live, LAN, Blocked, Allowlist, Ignored, Logging)
            }
        }

        public void EnsureFullScreenAfterLogin()
        {
            if (_isFullLicenseLocked) return;
            if (_isHiddenInTray || _isBannerMode)
            {
                ExpandToMainWindow();
            }
            if (!_isFullScreen)
            {
                ToggleFullScreenMode();
            }
        }

        public void ApplyLeftSidebarSectionStyles()
        {
            UserDisplaySettings cur = UserDisplaySettings.Current;
            ApplySidebarDockAndCollapseLayout();

            if (_sidebarSectionsPanel != null && _leftSidebarTopScroll != null)
            {
                double vpH = _leftSidebarTopScroll.ViewportHeight > 0.0
                    ? _leftSidebarTopScroll.ViewportHeight
                    : _leftSidebarTopScroll.ActualHeight;
                if (vpH > 0.0)
                {
                    _sidebarSectionsPanel.ViewportMinHeight = vpH;
                }
            }

            // Style Top/Middle/Bottom Divider Lines (Color, Length %, Width px, Height px)
            if (_sidebarDividerLines != null)
            {
                byte dr, dg, db;
                if (!SurfaceColorCatalog.TryParseHexRgb(cur.SidebarDividerColorHex, out dr, out dg, out db))
                {
                    dr = 46; dg = 74; db = 110;
                }
                Brush divBrush = WidgetTheme.FreezeBrush(Color.FromRgb(dr, dg, db));
                double divLenPct = WidgetTheme.ClampSafe(cur.SidebarDividerLengthPct, 10.0, 100.0);
                double divWidthPx = WidgetTheme.ClampSafe(cur.SidebarDividerWidthPx, 20.0, 265.0);
                double divHeightPx = WidgetTheme.ClampSafe(cur.SidebarDividerHeightPx, 1.0, 14.0);
                double renderedSpanPx = Math.Max(6.0, Math.Round(divWidthPx * (divLenPct / 100.0), 1));
                CornerRadius divCorner = new CornerRadius(Math.Min(6.0, divHeightPx * 0.5));

                for (int d = 0; d < _sidebarDividerLines.Length; d++)
                {
                    Border divLine = _sidebarDividerLines[d];
                    if (divLine == null) continue;
                    divLine.Background = divBrush;
                    divLine.Width = renderedSpanPx;
                    divLine.Height = divHeightPx;
                    divLine.CornerRadius = divCorner;
                    divLine.HorizontalAlignment = HorizontalAlignment.Center;
                }
            }

            for (int s = 0; s < 3; s++)
            {
                LeftSidebarSectionStyleConfig sc = cur.GetLeftSidebarSection(s);
                string defaultV = s == 0 ? "top" : (s == 2 ? "bottom" : "middle");
                string vMode = (sc != null && !string.IsNullOrEmpty(sc.VerticalAlignmentMode))
                    ? sc.VerticalAlignmentMode.Trim().ToLowerInvariant()
                    : defaultV;

                if (_leftSidebarSectionBorders != null && s < _leftSidebarSectionBorders.Length && _leftSidebarSectionBorders[s] != null)
                {
                    SurfaceThemePalette.StyleLeftSidebarSectionContainer(_leftSidebarSectionBorders[s], sc);
                }

                if (_sidebarSectionStacks != null && s < _sidebarSectionStacks.Length && _sidebarSectionStacks[s] != null)
                {
                    _sidebarSectionStacks[s].VerticalMode = vMode;
                }
            }

            if (_bottomOuterSidebarHost != null)
            {
                _bottomOuterSidebarHost.VerticalAlignment = VerticalAlignment.Stretch;
            }

            if (_sidebarSectionsPanel != null)
            {
                _sidebarSectionsPanel.InvalidateMeasure();
                _sidebarSectionsPanel.InvalidateArrange();
            }

            if (_tabButtons != null)
            {
                for (int i = 0; i < _tabButtons.Length; i++)
                {
                    if (_tabButtons[i] == null) continue;
                    int secIdx = GetLeftSidebarSectionForMainTab(i);
                    LeftSidebarSectionStyleConfig secCfg = cur.GetLeftSidebarSection(secIdx);
                    bool act = (i == _activeTabIndex);
                    SurfaceThemePalette.StyleVerticalNavigationTabButton(
                        _tabButtons[i],
                        SurfaceColorCatalog.GetMainTabSurfaceKey(i),
                        act,
                        true,
                        secCfg);
                }
            }
        }

        private void ApplySidebarDockAndCollapseLayout()
        {
            bool collapsed = _isLeftSidebarCollapsed;
            bool dockRight = UserDisplaySettings.Current.IsSidebarDockedRight;

            if (_leftSidebarColDef != null && _workspaceMainColDef != null)
            {
                if (dockRight)
                {
                    _leftSidebarColDef.Width = new GridLength(1, GridUnitType.Star);
                    _leftSidebarColDef.MinWidth = 0;
                    _leftSidebarColDef.MaxWidth = double.PositiveInfinity;

                    _workspaceMainColDef.Width = GridLength.Auto;
                    _workspaceMainColDef.MinWidth = collapsed ? 0 : 170;
                    _workspaceMainColDef.MaxWidth = collapsed ? 46 : 285;
                }
                else
                {
                    _leftSidebarColDef.Width = GridLength.Auto;
                    _leftSidebarColDef.MinWidth = collapsed ? 0 : 170;
                    _leftSidebarColDef.MaxWidth = collapsed ? 46 : 285;

                    _workspaceMainColDef.Width = new GridLength(1, GridUnitType.Star);
                    _workspaceMainColDef.MinWidth = 0;
                    _workspaceMainColDef.MaxWidth = double.PositiveInfinity;
                }
            }

            if (_mainNavBarBorder != null)
            {
                Grid.SetColumn(_mainNavBarBorder, dockRight ? 1 : 0);
                _mainNavBarBorder.BorderThickness = dockRight
                    ? new Thickness(1, 0, 0, 0)
                    : new Thickness(0, 0, 1, 0);
                _mainNavBarBorder.Padding = collapsed
                    ? new Thickness(4, 8, 4, 10)
                    : (dockRight ? new Thickness(6, 8, 10, 10) : new Thickness(10, 8, 6, 10));
            }

            if (_workspaceRightColumnGrid != null)
            {
                Grid.SetColumn(_workspaceRightColumnGrid, dockRight ? 0 : 1);
            }

            if (_leftSidebarTopScroll != null)
            {
                _leftSidebarTopScroll.Visibility = collapsed ? Visibility.Collapsed : Visibility.Visible;
            }
            if (_bottomOuterSidebarHost != null)
            {
                _bottomOuterSidebarHost.Visibility = collapsed ? Visibility.Collapsed : Visibility.Visible;
            }
            if (_bottomMainTabStrip != null)
            {
                _bottomMainTabStrip.Visibility = collapsed ? Visibility.Collapsed : Visibility.Visible;
            }
            if (_leftSidebarCollapseBtn != null)
            {
                if (dockRight)
                {
                    _leftSidebarCollapseBtn.Content = collapsed ? "◀" : "▶";
                    _leftSidebarCollapseBtn.HorizontalAlignment = collapsed ? HorizontalAlignment.Center : HorizontalAlignment.Left;
                    _leftSidebarCollapseBtn.Margin = collapsed ? new Thickness(0) : new Thickness(2, 0, 0, 5);
                }
                else
                {
                    _leftSidebarCollapseBtn.Content = collapsed ? "▶" : "◀";
                    _leftSidebarCollapseBtn.HorizontalAlignment = collapsed ? HorizontalAlignment.Center : HorizontalAlignment.Right;
                    _leftSidebarCollapseBtn.Margin = collapsed ? new Thickness(0) : new Thickness(0, 0, 2, 5);
                }
                _leftSidebarCollapseBtn.ToolTip = collapsed
                    ? "Expand navigation sidebar"
                    : "Collapse navigation sidebar";
            }
        }

        public SubscriptionAdminWorkspaceControl AdminMainWorkspace { get { return _adminMainWorkspace; } }
        public Button LeftSidebarCollapseButton { get { return _leftSidebarCollapseBtn; } }
        public bool IsLeftSidebarCollapsed { get { return _isLeftSidebarCollapsed; } }

        public void SetLeftSidebarCollapsed(bool collapsed)
        {
            _isLeftSidebarCollapsed = collapsed;
            ApplySidebarDockAndCollapseLayout();
            if (_subSubDropdownBorder != null && _subSubDropdownBorder.Visibility == Visibility.Visible)
            {
                Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(AlignSubSubDropdownUnderActiveSubTab));
            }
        }

        private static string GetBlockedRowStableKey(FirewallEventRecord ev)
        {
            if (ev == null) return "";
            if (ev.Sequence > 0) return "SEQ:" + ev.Sequence.ToString(CultureInfo.InvariantCulture);
            return (ev.TimestampUtcIso ?? "") + "|" + (ev.Direction ?? "") + "|" + (ev.RemoteIp ?? "") + "|" + (ev.Domain ?? "") + "|" + (ev.ProcessDisplay ?? "");
        }

        private static string GetLoggingRowStableKey(ConnectionRecord c)
        {
            if (c == null) return "";
            return (c.TimestampUtcIso ?? c.DateTimeLocal ?? "") + "|" + (c.Direction ?? "") + "|" + (c.SourceEndpoint ?? "") + "|" + (c.DestinationEndpoint ?? "") + "|" + (c.Domain ?? "") + "|" + c.ProcessId.ToString(CultureInfo.InvariantCulture);
        }

        private static void UpdateTableCheckedCountBadge(System.Collections.IEnumerable items, TextBlock badge)
        {
            if (badge == null) return;
            int cnt = 0;
            if (items != null)
            {
                foreach (object obj in items)
                {
                    ConnectionRecord cr = obj as ConnectionRecord;
                    if (cr != null)
                    {
                        if (cr.IsRowChecked) cnt++;
                        continue;
                    }
                    FirewallEventRecord fe = obj as FirewallEventRecord;
                    if (fe != null)
                    {
                        if (fe.IsRowChecked) cnt++;
                        continue;
                    }
                    LanPeerRecord lp = obj as LanPeerRecord;
                    if (lp != null && lp.IsRowChecked) cnt++;
                }
            }
            badge.Text = cnt.ToString(CultureInfo.InvariantCulture) + " checked";
            badge.Foreground = cnt > 0 ? WidgetTheme.BrushCyan : WidgetTheme.BrushTextMuted;
        }

        public void CheckAllLiveRows()
        {
            for (int i = 0; i < _liveRows.Count; i++)
            {
                ConnectionRecord c = _liveRows[i];
                if (c == null) continue;
                c.IsRowChecked = true;
                string rk = GetConnectionRowKey(c);
                if (!string.IsNullOrEmpty(rk)) _checkedLiveKeys.Add(rk);
            }
            UpdateTableCheckedCountBadge(_liveRows, _liveCheckedCountBadge);
        }

        public void ClearAllLiveRows()
        {
            _checkedLiveKeys.Clear();
            for (int i = 0; i < _liveRows.Count; i++)
            {
                if (_liveRows[i] != null) _liveRows[i].IsRowChecked = false;
            }
            UpdateTableCheckedCountBadge(_liveRows, _liveCheckedCountBadge);
        }

        public void CheckAllBlockedRows()
        {
            for (int i = 0; i < _blockedRows.Count; i++)
            {
                FirewallEventRecord ev = _blockedRows[i];
                if (ev == null) continue;
                ev.IsRowChecked = true;
                string rk = GetBlockedRowStableKey(ev);
                if (!string.IsNullOrEmpty(rk)) _checkedBlockedKeys.Add(rk);
            }
            UpdateTableCheckedCountBadge(_blockedRows, _blockedCheckedCountBadge);
        }

        public void ClearAllBlockedRows()
        {
            _checkedBlockedKeys.Clear();
            for (int i = 0; i < _blockedRows.Count; i++)
            {
                if (_blockedRows[i] != null) _blockedRows[i].IsRowChecked = false;
            }
            UpdateTableCheckedCountBadge(_blockedRows, _blockedCheckedCountBadge);
        }

        public void CheckAllLoggingRows()
        {
            if (_loggingGrid != null && _loggingGrid.Items != null)
            {
                for (int i = 0; i < _loggingGrid.Items.Count; i++)
                {
                    ConnectionRecord c = _loggingGrid.Items[i] as ConnectionRecord;
                    if (c == null) continue;
                    c.IsRowChecked = true;
                    string rk = GetLoggingRowStableKey(c);
                    if (!string.IsNullOrEmpty(rk)) _checkedLoggingKeys.Add(rk);
                }
                UpdateTableCheckedCountBadge(_loggingGrid.Items, _loggingCheckedCountBadge);
            }
        }

        public void ClearAllLoggingRows()
        {
            _checkedLoggingKeys.Clear();
            if (_loggingGrid != null && _loggingGrid.Items != null)
            {
                for (int i = 0; i < _loggingGrid.Items.Count; i++)
                {
                    ConnectionRecord c = _loggingGrid.Items[i] as ConnectionRecord;
                    if (c != null) c.IsRowChecked = false;
                }
                UpdateTableCheckedCountBadge(_loggingGrid.Items, _loggingCheckedCountBadge);
            }
        }

        public void CheckAllLanRows()
        {
            if (_lanGrid != null && _lanGrid.Items != null)
            {
                for (int i = 0; i < _lanGrid.Items.Count; i++)
                {
                    LanPeerRecord p = _lanGrid.Items[i] as LanPeerRecord;
                    if (p == null) continue;
                    p.IsRowChecked = true;
                    string rk = p.SelectionKey;
                    if (!string.IsNullOrEmpty(rk)) _checkedLanKeys.Add(rk);
                }
                UpdateTableCheckedCountBadge(_lanGrid.Items, _lanCheckedCountBadge);
            }
        }

        public void ClearAllLanRows()
        {
            _checkedLanKeys.Clear();
            if (_lanGrid != null && _lanGrid.Items != null)
            {
                for (int i = 0; i < _lanGrid.Items.Count; i++)
                {
                    LanPeerRecord p = _lanGrid.Items[i] as LanPeerRecord;
                    if (p != null) p.IsRowChecked = false;
                }
                UpdateTableCheckedCountBadge(_lanGrid.Items, _lanCheckedCountBadge);
            }
        }

        private static List<object> CollectCheckedOrSelectedGridRows(DataGrid grid)
        {
            List<object> targets = new List<object>();
            if (grid != null && grid.Items != null)
            {
                for (int i = 0; i < grid.Items.Count; i++)
                {
                    object item = grid.Items[i];
                    ConnectionRecord cr = item as ConnectionRecord;
                    if (cr != null)
                    {
                        if (cr.IsRowChecked) targets.Add(cr);
                        continue;
                    }
                    FirewallEventRecord fe = item as FirewallEventRecord;
                    if (fe != null)
                    {
                        if (fe.IsRowChecked) targets.Add(fe);
                        continue;
                    }
                    LanPeerRecord lp = item as LanPeerRecord;
                    if (lp != null && lp.IsRowChecked) targets.Add(lp);
                }
            }
            if (targets.Count == 0 && grid != null && grid.SelectedItem != null)
            {
                targets.Add(grid.SelectedItem);
            }
            return targets;
        }

        private void ExecuteCentralizedTableFirewallToggle(DataGrid grid, bool blockConnection, Action clearCheckedAfter)
        {
            List<object> rows = CollectCheckedOrSelectedGridRows(grid);
            if (rows.Count == 0)
            {
                SetFooterNotice("Check one or more rows (or select a row) first.");
                return;
            }
            if (rows.Count == 1)
            {
                HandleConnectionFirewallToggle(rows[0], blockConnection);
                if (clearCheckedAfter != null) clearCheckedAfter();
                return;
            }

            List<IpcRequest> reqs = new List<IpcRequest>();
            HashSet<string> dedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < rows.Count; i++)
            {
                string remoteIp = null;
                string domain = null;
                string procDisplay = null;
                ConnectionRecord conn = rows[i] as ConnectionRecord;
                if (conn != null)
                {
                    remoteIp = conn.RemoteIp;
                    domain = conn.Domain;
                    procDisplay = conn.ProcessDisplay;
                }
                else
                {
                    FirewallEventRecord ev = rows[i] as FirewallEventRecord;
                    if (ev != null)
                    {
                        remoteIp = ev.RemoteIp;
                        domain = ev.Domain;
                        procDisplay = ev.ProcessDisplay;
                    }
                    else
                    {
                        LanPeerRecord lp = rows[i] as LanPeerRecord;
                        if (lp != null)
                        {
                            remoteIp = lp.PeerIp;
                            domain = "";
                            procDisplay = (lp.ProcessSummary == "—") ? "" : lp.ProcessSummary;
                        }
                    }
                }
                if (string.IsNullOrEmpty(remoteIp)) continue;
                string dk = remoteIp + "|" + (domain ?? "");
                if (!dedup.Add(dk)) continue;

                reqs.Add(new IpcRequest
                {
                    Command = "SET_CONNECTION_FIREWALL",
                    Key = remoteIp,
                    Value = domain ?? "",
                    Extra = procDisplay ?? "",
                    BoolFlag = blockConnection
                });
            }

            if (reqs.Count == 0)
            {
                SetFooterNotice("Checked row(s) do not contain valid remote IP endpoints.");
                return;
            }

            SendBatchMutatingCommandsWithSingleAdminPrompt(
                string.Format("{0} {1} checked endpoint(s)", blockConnection ? "Block" : "Allow", reqs.Count),
                reqs,
                delegate(IpcResponse lastResp, int okCount)
                {
                    if (clearCheckedAfter != null) clearCheckedAfter();
                    if (lastResp != null && lastResp.Snapshot != null) _lastSnapshot = lastResp.Snapshot;
                    ApplySnapshotToUi();
                    if (_activeTabIndex == 2 && !_loggingShowcaseLocked) ExecuteLogScan();
                    string extraErr = (lastResp != null && !string.IsNullOrEmpty(lastResp.ExtraMeta))
                        ? (" · " + lastResp.ExtraMeta)
                        : "";
                    SetFooterNotice(string.Format("{0} {1} of {2} checked endpoint(s) in Kernel WFP & Firewall.{3}",
                        blockConnection ? "Blocked" : "Allowed", okCount, reqs.Count, extraErr));
                });
        }

        private void ExecuteCentralizedTablePauseBlocked15m(DataGrid grid, Action clearCheckedAfter)
        {
            List<object> rows = CollectCheckedOrSelectedGridRows(grid);
            if (rows.Count == 0)
            {
                SetFooterNotice("Check one or more blocked rows (or select a row) first.");
                return;
            }
            if (rows.Count == 1)
            {
                HandlePauseBlocked15Minutes(rows[0]);
                if (clearCheckedAfter != null) clearCheckedAfter();
                return;
            }

            List<IpcRequest> reqs = new List<IpcRequest>();
            HashSet<string> dedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < rows.Count; i++)
            {
                string remoteIp = null;
                string domain = null;
                string procDisplay = null;
                FirewallEventRecord ev = rows[i] as FirewallEventRecord;
                if (ev != null)
                {
                    remoteIp = ev.RemoteIp;
                    domain = ev.Domain;
                    procDisplay = ev.ProcessDisplay;
                }
                else
                {
                    ConnectionRecord conn = rows[i] as ConnectionRecord;
                    if (conn != null)
                    {
                        remoteIp = conn.RemoteIp;
                        domain = conn.Domain;
                        procDisplay = conn.ProcessDisplay;
                    }
                    else
                    {
                        LanPeerRecord lp = rows[i] as LanPeerRecord;
                        if (lp != null)
                        {
                            remoteIp = lp.PeerIp;
                            domain = "";
                            procDisplay = (lp.ProcessSummary == "—") ? "" : lp.ProcessSummary;
                        }
                    }
                }
                string dk = (remoteIp ?? "") + "|" + (domain ?? "");
                if (string.IsNullOrEmpty(remoteIp) && string.IsNullOrEmpty(domain)) continue;
                if (!dedup.Add(dk)) continue;

                reqs.Add(new IpcRequest
                {
                    Command = "PAUSE_BLOCK_15M",
                    Key = remoteIp ?? "",
                    Value = domain ?? "",
                    Extra = procDisplay ?? ""
                });
            }

            if (reqs.Count == 0)
            {
                SetFooterNotice("Checked row(s) do not contain valid endpoints to pause.");
                return;
            }

            SendBatchMutatingCommandsWithSingleAdminPrompt(
                string.Format("Pause block for 15 minutes on {0} checked target(s)", reqs.Count),
                reqs,
                delegate(IpcResponse lastResp, int okCount)
                {
                    if (clearCheckedAfter != null) clearCheckedAfter();
                    if (lastResp != null && lastResp.Snapshot != null) _lastSnapshot = lastResp.Snapshot;
                    ApplySnapshotToUi();
                    SetFooterNotice(string.Format("Paused block for 15 minutes across {0} of {1} checked target(s).", okCount, reqs.Count));
                });
        }

        private void ExecuteCentralizedTableIgnoreNoise(DataGrid grid, Action clearCheckedAfter)
        {
            List<object> rows = CollectCheckedOrSelectedGridRows(grid);
            if (rows.Count == 0)
            {
                SetFooterNotice("Check one or more rows (or select a row) first.");
                return;
            }
            if (rows.Count == 1)
            {
                HandleIgnoreRowClicked(rows[0]);
                if (clearCheckedAfter != null) clearCheckedAfter();
                return;
            }

            string reqScope = IgnoreScopes[_ignoreScopeIdx];
            if (string.Equals(reqScope, "Auto", StringComparison.OrdinalIgnoreCase)) reqScope = "";

            List<IpcRequest> reqs = new List<IpcRequest>();
            HashSet<string> dedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < rows.Count; i++)
            {
                int pid = 0;
                string procDisp = "";
                string remoteIp = "";
                int remotePort = 0;
                string domain = "";
                ConnectionRecord conn = rows[i] as ConnectionRecord;
                if (conn != null)
                {
                    pid = conn.ProcessId;
                    procDisp = conn.ProcessDisplay ?? "";
                    remoteIp = conn.RemoteIp ?? "";
                    remotePort = conn.RemotePort;
                    domain = conn.Domain ?? "";
                }
                else
                {
                    FirewallEventRecord ev = rows[i] as FirewallEventRecord;
                    if (ev != null)
                    {
                        pid = ev.ProcessId;
                        procDisp = ev.ProcessDisplay ?? "";
                        remoteIp = ev.RemoteIp ?? "";
                        remotePort = ev.RemotePort;
                        domain = ev.Domain ?? "";
                    }
                    else
                    {
                        LanPeerRecord lp = rows[i] as LanPeerRecord;
                        if (lp != null)
                        {
                            pid = 0;
                            procDisp = (lp.ProcessSummary == "—") ? "" : (lp.ProcessSummary ?? "");
                            remoteIp = lp.PeerIp ?? "";
                            remotePort = 0;
                            domain = "";
                        }
                    }
                }
                if (string.IsNullOrEmpty(remoteIp) && string.IsNullOrEmpty(domain)) continue;
                string dk = procDisp + "|" + remoteIp + "|" + domain + "|" + remotePort.ToString(CultureInfo.InvariantCulture);
                if (!dedup.Add(dk)) continue;

                reqs.Add(new IpcRequest
                {
                    Command = "ADD_IGNORE_RULE",
                    Minutes = pid,
                    Key = procDisp,
                    Value = remoteIp,
                    ServiceFilter = remotePort.ToString(CultureInfo.InvariantCulture),
                    DomainFilter = domain,
                    Extra = reqScope
                });
            }

            if (reqs.Count == 0)
            {
                SetFooterNotice("Checked row(s) do not contain valid domain or IP targets to ignore.");
                return;
            }

            SendBatchMutatingCommandsWithSingleAdminPrompt(
                string.Format("Ignore repetitive UI noise for {0} checked target(s)", reqs.Count),
                reqs,
                delegate(IpcResponse lastResp, int okCount)
                {
                    if (clearCheckedAfter != null) clearCheckedAfter();
                    if (lastResp != null && lastResp.Snapshot != null) _lastSnapshot = lastResp.Snapshot;
                    ApplySnapshotToUi();
                    if (_activeTabIndex == 2 && !_loggingShowcaseLocked) ExecuteLogScan();
                    SetFooterNotice(string.Format("Muted repetitive UI noise for {0} of {1} checked target(s) (100% WFP enforcement & disk logging remain active).", okCount, reqs.Count));
                });
        }

        // --- TAB 0: LIVE CONNECTIONS ---
        private Grid BuildLiveConnectionsPanel()
        {
            Grid panel = new Grid();
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            panel.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            Button btnLiveBlock = WidgetTheme.MakeTacticalButton(
                "⛔ Block",
                WidgetTheme.BrushCrimsonBright,
                WidgetTheme.BrushCrimsonDim,
                WidgetTheme.BrushCrimson,
                new Thickness(10, 2.5, 10, 2.5));
            btnLiveBlock.ToolTip = "Block checked (or selected) live connection endpoint(s) immediately in Kernel WFP & Windows Firewall";
            btnLiveBlock.Click += delegate { ExecuteCentralizedTableFirewallToggle(_liveGrid, true, ClearAllLiveRows); };

            Button btnLiveAllow = WidgetTheme.MakeTacticalButton(
                "✓ Allow",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(10, 2.5, 10, 2.5));
            btnLiveAllow.ToolTip = "Allow checked (or selected) connection endpoint(s) in WinSecurePC Firewall";
            btnLiveAllow.Click += delegate { ExecuteCentralizedTableFirewallToggle(_liveGrid, false, ClearAllLiveRows); };

            Button btnLiveIgnore = WidgetTheme.MakeTacticalButton(
                "🔇 Ignore",
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.BrushInputBg,
                WidgetTheme.BrushBorderBright,
                new Thickness(10, 2.5, 10, 2.5));
            btnLiveIgnore.ToolTip = "Mute UI clutter & unread counters for checked (or selected) target(s) while keeping 100% of Kernel WFP enforcement & disk audit logs active";
            btnLiveIgnore.Click += delegate { ExecuteCentralizedTableIgnoreNoise(_liveGrid, ClearAllLiveRows); };

            _liveTopActionStrip = WidgetTheme.BuildLockedCenteredTableActionStrip(
                CheckAllLiveRows,
                ClearAllLiveRows,
                out _liveCheckedCountBadge,
                btnLiveBlock,
                btnLiveAllow,
                btnLiveIgnore);
            Grid.SetRow(_liveTopActionStrip, 0);
            panel.Children.Add(_liveTopActionStrip);

            _liveGrid = new DataGrid();
            RegisterSortableAutoGrid(_liveGrid);
            _liveGrid.Columns.Add(WidgetTheme.BuildRowSelectionCheckBoxColumn(delegate(object rowObj, bool isChecked)
            {
                ConnectionRecord cr = rowObj as ConnectionRecord;
                if (cr != null)
                {
                    cr.IsRowChecked = isChecked;
                    string rk = GetConnectionRowKey(cr);
                    if (!string.IsNullOrEmpty(rk))
                    {
                        if (isChecked) _checkedLiveKeys.Add(rk);
                        else _checkedLiveKeys.Remove(rk);
                    }
                    UpdateTableCheckedCountBadge(_liveRows, _liveCheckedCountBadge);
                }
            }));
            DataGridTextColumn liveTimeCol = WidgetTheme.MakeAutoCol("Time", "DisplayTime", true, 76, 132);
            liveTimeCol.SortMemberPath = "TimestampUtcIso";
            _liveGrid.Columns.Add(liveTimeCol);
            _liveGrid.Columns.Add(WidgetTheme.MakeAutoCol("Dir", "Direction", true, 42, 66));
            _liveGrid.Columns.Add(WidgetTheme.MakeAutoCol("Process", "ProcessDisplay", false, 88, 175));
            _liveGrid.Columns.Add(WidgetTheme.MakeAutoCol("Sig", "SignatureBadge", false, 54, 88));
            _liveGrid.Columns.Add(WidgetTheme.BuildEndpointWithWhoisColumn("SRC", "SourceEndpoint", "SourceEndpoint", "CanWhoisSource", 112, 165, delegate(object r) { HandleInlineWhoisClicked(r, true); }));
            _liveGrid.Columns.Add(WidgetTheme.BuildEndpointWithWhoisColumn("DST", "DestinationEndpoint", "DestinationEndpoint", "CanWhoisDestination", 128, 210, delegate(object r) { HandleInlineWhoisClicked(r, false); }));
            _liveGrid.Columns.Add(BuildDomainWithCertColumn(OpenCertificateInspector));
            _liveGrid.Columns.Add(BuildCertStatusColumn("TlsCertDetail"));
            _liveGrid.Columns.Add(WidgetTheme.MakeCountryFlagColumn("Country", "CountryCode", null, "CountryName", 118, 185));
            _liveGrid.Columns.Add(WidgetTheme.MakeAutoCol("Zone", "RegionBadge", true, 50, 82));
            _liveGrid.Columns.Add(WidgetTheme.MakeInfraCol("Registration (WHOIS)", "DomainRegistrationSummary", "DomainInfraTooltip", 118, 168));
            _liveGrid.Columns.Add(WidgetTheme.MakeInfraCol("Auth DNS (NS)", "AuthoritativeDnsSummary", "DomainInfraTooltip", 122, 178));
            _liveGrid.Columns.Add(WidgetTheme.MakeInfraCol("Web Hosting & CDN", "WebHostingSummary", "DomainInfraTooltip", 135, 198));
            _liveGrid.Columns.Add(BuildProfileColumn());
            _liveGrid.Columns.Add(BuildVerdictStatusTextColumn("Verdict"));
            WidgetTheme.RegisterTableColumnManager(_liveGrid, "main.live");

            _liveGrid.SelectionChanged += delegate
            {
                ConnectionRecord sel = _liveGrid.SelectedItem as ConnectionRecord;
                if (sel != null)
                {
                    string profInfo = !string.IsNullOrEmpty(sel.InterfaceName)
                        ? string.Format("{0} [{1}]", sel.InterfaceName, sel.FirewallProfile)
                        : (sel.FirewallProfile ?? "Active");
                    SetFooterNotice(string.Format("NIC {0} | SRC {1} -> DST {2} | {3}",
                        profInfo, sel.SourceEndpoint, sel.DestinationEndpoint,
                        !string.IsNullOrEmpty(sel.TlsCertDetail) ? sel.TlsCertDetail : sel.Reason));
                }
            };
            _liveGrid.MouseDoubleClick += delegate(object sender, MouseButtonEventArgs e)
            {
                if (ForensicContextMenuBuilder.IsInteractiveButtonOrColumnHeader(e.OriginalSource as DependencyObject)) return;
                ConnectionRecord sel = _liveGrid.SelectedItem as ConnectionRecord;
                if (sel != null)
                {
                    if (IsLicenseTierAllowedInUi(2))
                    {
                        InvestigateProcessAndOpenForensics(sel.ProcessId, sel.ProcessDisplay, sel.ProcessPath);
                    }
                    else
                    {
                        RunOpenSslCertificateCheck(sel.Domain, sel.RemoteIp, sel.RemotePort, sel.ProcessDisplay, this);
                    }
                }
            };
            AttachLiveGridContextMenu(_liveGrid);

            _liveGrid.ItemsSource = _liveRows;
            Grid.SetRow(_liveGrid, 1);
            panel.Children.Add(_liveGrid);

            StackPanel actionRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 6, 0, 0) };

            Button investigateBtn = WidgetTheme.MakeTacticalButton("Analyze Process (Network Traffic Analysis)", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 3, 10, 3));
            _liveAnalyzeBtn = investigateBtn;
            investigateBtn.Margin = new Thickness(0, 0, 7, 0);
            investigateBtn.ToolTip = "Run full read-only Network Traffic Analysis forensic breakdown on the selected process (PPID, PID, Service, Registry, Binary & Web/Endpoint Flow Graph)";
            investigateBtn.Click += delegate
            {
                List<object> targets = CollectCheckedOrSelectedGridRows(_liveGrid);
                ConnectionRecord sel = targets.Count > 0 ? (targets[0] as ConnectionRecord) : null;
                if (sel == null && _liveGrid.Items.Count > 0)
                {
                    sel = _liveGrid.Items[0] as ConnectionRecord;
                    if (sel != null) _liveGrid.SelectedIndex = 0;
                }
                if (sel == null)
                {
                    SelectTab(5);
                    SetFooterNotice("Check or select a connection row, or choose a process on the Network Traffic Analysis page.");
                    return;
                }
                InvestigateProcessAndOpenForensics(sel.ProcessId, sel.ProcessDisplay, sel.ProcessPath);
            };

            Button copyBtn = WidgetTheme.MakeTacticalButton("Copy Flow & Cert", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 4, 10, 4));
            copyBtn.Margin = new Thickness(0, 0, 8, 0);
            copyBtn.Click += delegate
            {
                List<object> targets = CollectCheckedOrSelectedGridRows(_liveGrid);
                if (targets.Count > 0)
                {
                    StringBuilder sb = new StringBuilder();
                    for (int i = 0; i < targets.Count; i++)
                    {
                        ConnectionRecord sel = targets[i] as ConnectionRecord;
                        if (sel == null) continue;
                        if (sb.Length > 0) sb.AppendLine();
                        sb.AppendFormat("{0} ({1}) | NIC {2} [{3}] | SRC {4} -> DST {5} | {6} [{7}] | Cert: {8}",
                            sel.ProcessDisplay, sel.ProcessId, sel.InterfaceName, sel.FirewallProfile, sel.SourceEndpoint, sel.DestinationEndpoint, sel.Domain, sel.CountryCode, sel.TlsCertBadge);
                    }
                    if (sb.Length > 0)
                    {
                        Clipboard.SetText(sb.ToString());
                        SetFooterNotice(string.Format("Copied {0} flow & TLS certificate record(s) to clipboard.", targets.Count));
                    }
                }
            };

            Button ignoreLiveBtn = WidgetTheme.MakeTacticalButton("Ignore Selected Noise", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 4, 10, 4));
            ignoreLiveBtn.ToolTip = "Mute selected repetitive process/domain/IP from Live/Blocked views while keeping 100% of Kernel WFP enforcement & disk audit logging active";
            ignoreLiveBtn.Click += delegate
            {
                ExecuteCentralizedTableIgnoreNoise(_liveGrid, ClearAllLiveRows);
            };

            actionRow.Children.Add(investigateBtn);
            actionRow.Children.Add(copyBtn);
            ignoreLiveBtn.Margin = new Thickness(0, 0, 8, 0);
            actionRow.Children.Add(ignoreLiveBtn);
            actionRow.Children.Add(WidgetTheme.MakeEditColumnsButton(delegate { return _liveGrid; }, SetFooterNotice, new Thickness(9, 4, 9, 4)));
            Grid.SetRow(actionRow, 2);
            panel.Children.Add(actionRow);

            return panel;
        }

        // --- TAB 1: BLOCKED ("Unblock Process 15m" removed; "Pause Block 15m" added right of "Allow") ---
        private Grid BuildBlockedEventsPanel()
        {
            Grid panel = new Grid();
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            panel.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            Button btnBlkAllow = WidgetTheme.MakeTacticalButton(
                "✓ Allow",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(10, 2.5, 10, 2.5));
            btnBlkAllow.ToolTip = "Allow checked (or selected) blocked endpoint(s) in WinSecurePC Firewall";
            btnBlkAllow.Click += delegate { ExecuteCentralizedTableFirewallToggle(_blockedGrid, false, ClearAllBlockedRows); };

            Button btnBlkPause15m = WidgetTheme.MakeTacticalButton(
                "⏸ Pause Block 15m",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushAmber,
                new Thickness(10, 2.5, 10, 2.5));
            btnBlkPause15m.ToolTip = "Temporarily pause firewall blocking for 15 minutes on checked (or selected) target(s)";
            btnBlkPause15m.Click += delegate { ExecuteCentralizedTablePauseBlocked15m(_blockedGrid, ClearAllBlockedRows); };

            Button btnBlkBlock = WidgetTheme.MakeTacticalButton(
                "⛔ Block",
                WidgetTheme.BrushCrimsonBright,
                WidgetTheme.BrushCrimsonDim,
                WidgetTheme.BrushCrimson,
                new Thickness(10, 2.5, 10, 2.5));
            btnBlkBlock.ToolTip = "Enforce explicit block rule on checked (or selected) endpoint(s) in Kernel WFP & Windows Firewall";
            btnBlkBlock.Click += delegate { ExecuteCentralizedTableFirewallToggle(_blockedGrid, true, ClearAllBlockedRows); };

            Button btnBlkIgnore = WidgetTheme.MakeTacticalButton(
                "🔇 Ignore",
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.BrushInputBg,
                WidgetTheme.BrushBorderBright,
                new Thickness(10, 2.5, 10, 2.5));
            btnBlkIgnore.ToolTip = "Mute repetitive blocked UI noise & unread counters for checked (or selected) target(s) while keeping 100% of Kernel WFP blocking & disk audit logging active";
            btnBlkIgnore.Click += delegate { ExecuteCentralizedTableIgnoreNoise(_blockedGrid, ClearAllBlockedRows); };

            _blockedTopActionStrip = WidgetTheme.BuildLockedCenteredTableActionStrip(
                CheckAllBlockedRows,
                ClearAllBlockedRows,
                out _blockedCheckedCountBadge,
                btnBlkAllow,
                btnBlkPause15m,
                btnBlkBlock,
                btnBlkIgnore);
            Grid.SetRow(_blockedTopActionStrip, 0);
            panel.Children.Add(_blockedTopActionStrip);

            _blockedGrid = new DataGrid();
            RegisterSortableAutoGrid(_blockedGrid);
            _blockedGrid.Columns.Add(WidgetTheme.BuildRowSelectionCheckBoxColumn(delegate(object rowObj, bool isChecked)
            {
                FirewallEventRecord fe = rowObj as FirewallEventRecord;
                if (fe != null)
                {
                    fe.IsRowChecked = isChecked;
                    string rk = GetBlockedRowStableKey(fe);
                    if (!string.IsNullOrEmpty(rk))
                    {
                        if (isChecked) _checkedBlockedKeys.Add(rk);
                        else _checkedBlockedKeys.Remove(rk);
                    }
                    UpdateTableCheckedCountBadge(_blockedRows, _blockedCheckedCountBadge);
                }
            }));
            DataGridTextColumn blkTimeCol = WidgetTheme.MakeAutoCol("Time", "DisplayTime", true, 76, 132);
            blkTimeCol.SortMemberPath = "Sequence";
            _blockedGrid.Columns.Add(blkTimeCol);
            _blockedGrid.Columns.Add(WidgetTheme.MakeAutoCol("Dir", "Direction", true, 42, 66));
            _blockedGrid.Columns.Add(WidgetTheme.MakeAutoCol("Process", "ProcessDisplay", false, 88, 165));
            _blockedGrid.Columns.Add(WidgetTheme.MakeAutoCol("Sig", "SignatureBadge", false, 54, 88));
            _blockedGrid.Columns.Add(WidgetTheme.BuildEndpointWithWhoisColumn("SRC", "SourceEndpoint", "SourceEndpoint", "CanWhoisSource", 112, 175, delegate(object r) { HandleInlineWhoisClicked(r, true); }));
            _blockedGrid.Columns.Add(WidgetTheme.BuildEndpointWithWhoisColumn("DST", "DestinationEndpoint", "DestinationEndpoint", "CanWhoisDestination", 124, 198, delegate(object r) { HandleInlineWhoisClicked(r, false); }));
            _blockedGrid.Columns.Add(WidgetTheme.MakeAutoCol("Domain", "Domain", true, 96, 175));
            _blockedGrid.Columns.Add(BuildCertStatusColumn("TlsCertBadge"));
            _blockedGrid.Columns.Add(WidgetTheme.MakeCountryFlagColumn("Country", "CountryCode", null, "CountryName", 118, 185));
            _blockedGrid.Columns.Add(WidgetTheme.MakeInfraCol("Registration (WHOIS)", "DomainRegistrationSummary", "DomainInfraTooltip", 115, 162));
            _blockedGrid.Columns.Add(WidgetTheme.MakeInfraCol("Auth DNS (NS)", "AuthoritativeDnsSummary", "DomainInfraTooltip", 120, 172));
            _blockedGrid.Columns.Add(WidgetTheme.MakeInfraCol("Web Hosting & CDN", "WebHostingSummary", "DomainInfraTooltip", 132, 188));
            _blockedGrid.Columns.Add(BuildProfileColumn());
            _blockedGrid.Columns.Add(WidgetTheme.MakeAutoCol("Rule / Reason", "Reason", false, 118, 210));
            _blockedGrid.Columns.Add(BuildVerdictStatusTextColumn("Action"));
            WidgetTheme.RegisterTableColumnManager(_blockedGrid, "main.blocked");

            _blockedGrid.MouseDoubleClick += delegate(object sender, MouseButtonEventArgs e)
            {
                if (ForensicContextMenuBuilder.IsInteractiveButtonOrColumnHeader(e.OriginalSource as DependencyObject)) return;
                FirewallEventRecord sel = _blockedGrid.SelectedItem as FirewallEventRecord;
                if (sel != null)
                {
                    if (IsLicenseTierAllowedInUi(2))
                    {
                        InvestigateProcessAndOpenForensics(sel.ProcessId, sel.ProcessDisplay, sel.ProcessPath);
                    }
                    else
                    {
                        RunOpenSslCertificateCheck(sel.Domain, sel.RemoteIp, sel.RemotePort, sel.ProcessDisplay, this);
                    }
                }
            };
            AttachBlockedGridContextMenu(_blockedGrid);

            _blockedGrid.ItemsSource = _blockedRows;
            Grid.SetRow(_blockedGrid, 1);
            panel.Children.Add(_blockedGrid);

            Grid actionRow = new Grid { Margin = new Thickness(0, 6, 0, 0) };
            actionRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            actionRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel leftBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            Button analyzeBlkBtn = WidgetTheme.MakeTacticalButton("Analyze Process", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 3, 10, 3));
            _blockedAnalyzeBtn = analyzeBlkBtn;
            analyzeBlkBtn.Margin = new Thickness(0, 0, 7, 0);
            analyzeBlkBtn.ToolTip = "Open full Traffic Analysis forensic breakdown for the blocked process";
            analyzeBlkBtn.Click += delegate
            {
                List<object> targets = CollectCheckedOrSelectedGridRows(_blockedGrid);
                FirewallEventRecord sel = targets.Count > 0 ? (targets[0] as FirewallEventRecord) : null;
                if (sel == null && _blockedGrid.Items.Count > 0) sel = _blockedGrid.Items[0] as FirewallEventRecord;
                if (sel != null)
                {
                    InvestigateProcessAndOpenForensics(sel.ProcessId, sel.ProcessDisplay, sel.ProcessPath);
                }
            };
            leftBtns.Children.Add(analyzeBlkBtn);

            Button allowProcPerm = WidgetTheme.MakeTacticalButton("Allow Process (Permanent)", WidgetTheme.BrushEmerald, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 4, 10, 4));
            allowProcPerm.Margin = new Thickness(0, 0, 8, 0);
            allowProcPerm.Click += delegate { AllowFromSelectedBlocked("Process", 0); };

            Button allowIpPerm = WidgetTheme.MakeTacticalButton("Allow IP (Permanent)", WidgetTheme.BrushCyan, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 4, 10, 4));
            allowIpPerm.Margin = new Thickness(0, 0, 8, 0);
            allowIpPerm.Click += delegate { AllowFromSelectedBlocked("Ip", 0); };

            Button allowDomPerm = WidgetTheme.MakeTacticalButton("Allow Domain (Permanent)", WidgetTheme.BrushCyan, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 4, 10, 4));
            allowDomPerm.Margin = new Thickness(0, 0, 8, 0);
            allowDomPerm.Click += delegate { AllowFromSelectedBlocked("Domain", 0); };

            Button ignoreBlkBtn = WidgetTheme.MakeTacticalButton("Ignore Selected", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 4, 10, 4));
            ignoreBlkBtn.ToolTip = "Mute repetitive blocked telemetry from UI & unread badges while keeping 100% of Kernel WFP blocking & disk audit logging active";
            ignoreBlkBtn.Click += delegate
            {
                ExecuteCentralizedTableIgnoreNoise(_blockedGrid, ClearAllBlockedRows);
            };

            leftBtns.Children.Add(allowProcPerm);
            leftBtns.Children.Add(allowIpPerm);
            leftBtns.Children.Add(allowDomPerm);
            leftBtns.Children.Add(ignoreBlkBtn);
            Grid.SetColumn(leftBtns, 0);
            actionRow.Children.Add(leftBtns);

            StackPanel rightControls = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            _blockedDirCycleBtn = WidgetTheme.MakeTacticalButton("Dir: ALL", WidgetTheme.BrushCyan, WidgetTheme.BrushInputBg, WidgetTheme.BrushBorder, new Thickness(9, 4, 9, 4));
            _blockedDirCycleBtn.Margin = new Thickness(6, 0, 8, 0);
            _blockedDirCycleBtn.ToolTip = "Filter Blocked Events by Direction (ALL / OUT / IN)";
            _blockedDirCycleBtn.Click += delegate
            {
                _blockedDirIdx = (_blockedDirIdx + 1) % BlockedDirFilters.Length;
                RebuildSelectorLabel(_blockedDirCycleBtn, "Dir: " + BlockedDirFilters[_blockedDirIdx]);
                ApplyGridsFromSnapshot();
            };

            _chkShowAckedHistory = WidgetTheme.MakeColoredCheckBox(
                "Show Ack'd History",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushTextSecondary);
            _chkShowAckedHistory.IsChecked = true;
            _chkShowAckedHistory.VerticalAlignment = VerticalAlignment.Center;
            _chkShowAckedHistory.Margin = new Thickness(0, 0, 10, 0);
            _chkShowAckedHistory.Click += delegate
            {
                if (_suppressCheckEvents) return;
                _showAckedBlockedHistory = (_chkShowAckedHistory.IsChecked == true);
                ApplyGridsFromSnapshot();
            };

            _ackAlertsBtn = WidgetTheme.MakeTacticalButton("✓ Ack Alerts", WidgetTheme.BrushAmber, WidgetTheme.BrushAmberDim, WidgetTheme.BrushAmber, new Thickness(10, 4, 10, 4));
            _ackAlertsBtn.ToolTip = "Acknowledge unread block alerts (records LastAckUtc watermark and clears alert flash without deleting audit logs)";
            _ackAlertsBtn.Click += delegate { OnAckAlertsClicked(); };

            rightControls.Children.Add(_blockedDirCycleBtn);
            rightControls.Children.Add(_chkShowAckedHistory);
            _ackAlertsBtn.Margin = new Thickness(0, 0, 7, 0);
            rightControls.Children.Add(_ackAlertsBtn);
            rightControls.Children.Add(WidgetTheme.MakeEditColumnsButton(delegate { return _blockedGrid; }, SetFooterNotice, new Thickness(9, 4, 9, 4)));
            Grid.SetColumn(rightControls, 1);
            actionRow.Children.Add(rightControls);

            Grid.SetRow(actionRow, 2);
            panel.Children.Add(actionRow);

            return panel;
        }

        // --- TAB 7: LOCAL NETWORK (LAN & VIRTUAL SWITCHES) ---
        private Grid BuildLocalLanPanel()
        {
            Grid panel = new Grid();
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            panel.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Border hdrCard = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 0, 0, 6)
            };
            Grid lanHdrGrid = new Grid();
            lanHdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            lanHdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _lanSummaryText = WidgetTheme.MakeSingleLineText(
                "Local Network (LAN) & Virtual Switches — Merging live RFC1918 / RDP (TCP+UDP 3389) sessions & reachable ARP peers (Physical LAN vs CONTAINER / VM isolated)",
                11.2, FontWeights.SemiBold, WidgetTheme.BrushEmerald, WidgetTheme.FontUi);
            Grid.SetColumn(_lanSummaryText, 0);
            lanHdrGrid.Children.Add(_lanSummaryText);

            Button editLanColsBtn = WidgetTheme.MakeEditColumnsButton(delegate { return _lanGrid; }, SetFooterNotice, new Thickness(8, 2.5, 8, 2.5));
            editLanColsBtn.Margin = new Thickness(8, 0, 0, 0);
            Grid.SetColumn(editLanColsBtn, 1);
            lanHdrGrid.Children.Add(editLanColsBtn);

            hdrCard.Child = lanHdrGrid;
            Grid.SetRow(hdrCard, 0);
            panel.Children.Add(hdrCard);

            Button btnLanBlock = WidgetTheme.MakeTacticalButton(
                "⛔ Block",
                WidgetTheme.BrushCrimsonBright,
                WidgetTheme.BrushCrimsonDim,
                WidgetTheme.BrushCrimson,
                new Thickness(10, 2.5, 10, 2.5));
            btnLanBlock.ToolTip = "Block checked (or selected) LAN / Container peer IP(s) in Kernel WFP & Windows Firewall (Local NIC, Default Gateway & active RDP/SSH sessions are anti-lockout protected)";
            btnLanBlock.Click += delegate { ExecuteCentralizedTableFirewallToggle(_lanGrid, true, ClearAllLanRows); };

            Button btnLanAllow = WidgetTheme.MakeTacticalButton(
                "✓ Allow",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(10, 2.5, 10, 2.5));
            btnLanAllow.ToolTip = "Allow checked (or selected) LAN / Container peer IP(s) in WinSecurePC Firewall";
            btnLanAllow.Click += delegate { ExecuteCentralizedTableFirewallToggle(_lanGrid, false, ClearAllLanRows); };

            Button btnLanPause15m = WidgetTheme.MakeTacticalButton(
                "⏸ Pause Block 15m",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushAmber,
                new Thickness(10, 2.5, 10, 2.5));
            btnLanPause15m.ToolTip = "Temporarily pause blocking for 15 minutes on checked (or selected) LAN peer IP(s)";
            btnLanPause15m.Click += delegate { ExecuteCentralizedTablePauseBlocked15m(_lanGrid, ClearAllLanRows); };

            Button btnLanIgnore = WidgetTheme.MakeTacticalButton(
                "🔇 Ignore",
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.BrushInputBg,
                WidgetTheme.BrushBorderBright,
                new Thickness(10, 2.5, 10, 2.5));
            btnLanIgnore.ToolTip = "Mute UI clutter for checked (or selected) LAN peer(s) while keeping 100% of Kernel WFP enforcement & disk audit logging active";
            btnLanIgnore.Click += delegate { ExecuteCentralizedTableIgnoreNoise(_lanGrid, ClearAllLanRows); };

            _lanTopActionStrip = WidgetTheme.BuildLockedCenteredTableActionStrip(
                CheckAllLanRows,
                ClearAllLanRows,
                out _lanCheckedCountBadge,
                btnLanBlock,
                btnLanAllow,
                btnLanPause15m,
                btnLanIgnore);
            Grid.SetRow(_lanTopActionStrip, 1);
            panel.Children.Add(_lanTopActionStrip);

            _lanGrid = new DataGrid();
            RegisterSortableAutoGrid(_lanGrid);
            _lanGrid.Columns.Add(WidgetTheme.BuildRowSelectionCheckBoxColumn(delegate(object rowObj, bool isChecked)
            {
                LanPeerRecord lp = rowObj as LanPeerRecord;
                if (lp != null)
                {
                    lp.IsRowChecked = isChecked;
                    string rk = lp.SelectionKey;
                    if (!string.IsNullOrEmpty(rk))
                    {
                        if (isChecked) _checkedLanKeys.Add(rk);
                        else _checkedLanKeys.Remove(rk);
                    }
                    UpdateTableCheckedCountBadge(_lanGrid.Items, _lanCheckedCountBadge);
                }
            }));
            _lanGrid.Columns.Add(WidgetTheme.MakeAutoCol("Peer IP", "PeerIp", true, 122, 220));
            _lanGrid.Columns.Add(WidgetTheme.MakeAutoCol("Scope", "ScopeBadge", true, 118, 175));
            _lanGrid.Columns.Add(WidgetTheme.MakeAutoCol("State", "NeighborState", true, 115, 175));
            _lanGrid.Columns.Add(WidgetTheme.MakeAutoCol("Dir", "Direction", true, 48, 80));
            _lanGrid.Columns.Add(WidgetTheme.MakeAutoCol("Active Services / Discovery", "ActiveServices", false, 180, 360));
            _lanGrid.Columns.Add(WidgetTheme.MakeAutoCol("Process", "ProcessSummary", false, 130, 280));
            _lanGrid.Columns.Add(WidgetTheme.MakeAutoCol("Interface", "InterfaceName", false, 120, 240));
            _lanGrid.Columns.Add(WidgetTheme.MakeAutoCol("Profile", "FirewallProfile", true, 72, 120));
            _lanGrid.Columns.Add(WidgetTheme.MakeAutoCol("MAC Address", "MacAddress", true, 135, 190));
            _lanGrid.Columns.Add(WidgetTheme.MakeInfraCol("Registration (WHOIS)", "DomainRegistrationSummary", "DomainInfraTooltip", 132, 200));
            _lanGrid.Columns.Add(WidgetTheme.MakeInfraCol("Auth DNS (NS)", "AuthoritativeDnsSummary", "DomainInfraTooltip", 138, 210));
            _lanGrid.Columns.Add(WidgetTheme.MakeInfraCol("Web Hosting & CDN", "WebHostingSummary", "DomainInfraTooltip", 145, 230));
            _lanGrid.Columns.Add(BuildVerdictStatusTextColumn("Verdict"));
            WidgetTheme.RegisterTableColumnManager(_lanGrid, "main.lan");
            _lanGrid.MouseDoubleClick += delegate(object sender, MouseButtonEventArgs e)
            {
                if (ForensicContextMenuBuilder.IsInteractiveButtonOrColumnHeader(e.OriginalSource as DependencyObject)) return;
                if (!IsLicenseTierAllowedInUi(2)) return;
                LanPeerRecord p = _lanGrid.SelectedItem as LanPeerRecord;
                if (p != null) InvestigateLanPeerProcess(p);
            };
            AttachLanGridContextMenu(_lanGrid);
            Grid.SetRow(_lanGrid, 2);
            panel.Children.Add(_lanGrid);

            return panel;
        }

        private static void SelectRowUnderRightClick(DataGrid grid, MouseButtonEventArgs e)
        {
            if (grid == null || e == null) return;
            DependencyObject dep = e.OriginalSource as DependencyObject;
            while (dep != null && !(dep is DataGridRow))
            {
                dep = VisualTreeHelper.GetParent(dep);
            }
            DataGridRow row = dep as DataGridRow;
            if (row != null && row.Item != null)
            {
                grid.SelectedItem = row.Item;
            }
        }

        private void AttachLiveGridContextMenu(DataGrid grid)
        {
            if (grid == null) return;
            grid.MouseRightButtonUp += delegate(object sender, MouseButtonEventArgs e)
            {
                SelectRowUnderRightClick(grid, e);
                ConnectionRecord c = grid.SelectedItem as ConnectionRecord;
                if (c == null) return;

                ForensicContextTarget target = new ForensicContextTarget
                {
                    HeaderTitle = string.Format("{0}{1} · {2}",
                        string.IsNullOrEmpty(c.ProcessDisplay) ? "Connection" : c.ProcessDisplay,
                        c.ProcessId > 0 ? (" (PID " + c.ProcessId + ")") : "",
                        !string.IsNullOrEmpty(c.Domain) && c.Domain != "—" ? c.Domain : (c.RemoteIp ?? "Endpoint")),
                    HeaderSubtitle = string.Format("LIVE CONNECTION · {0} {1} · {2} [{3}]",
                        c.Direction ?? "OUT",
                        c.Protocol ?? "TCP",
                        c.DestinationEndpoint ?? c.RemoteIp ?? "—",
                        c.CountryCode ?? "--"),
                    Pid = c.ProcessId,
                    ProcessOrServiceName = c.ProcessDisplay,
                    ExecutablePath = c.ProcessPath,
                    Domain = c.Domain,
                    RemoteIp = c.RemoteIp,
                    RemotePort = c.RemotePort,
                    CountryCode = c.CountryCode,
                    ModalOwnerWindow = this
                };

                ContextMenu cm = ForensicContextMenuBuilder.CreateUniversalMenu(grid, target, delegate(ContextMenu m)
                {
                    m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("FIREWALL & CLIPBOARD ACTIONS"));
                    if (c.ShowBlockButton)
                    {
                        m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("⛔ Block Endpoint Now (" + (c.RemoteIp ?? "IP") + ")", WidgetTheme.BrushCrimsonBright, true, delegate
                        {
                            HandleConnectionFirewallToggle(c, true);
                        }));
                    }
                    else if (c.ShowAllowButton)
                    {
                        m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("✓ Allow Endpoint Now (" + (c.RemoteIp ?? "IP") + ")", WidgetTheme.BrushEmerald, true, delegate
                        {
                            HandleConnectionFirewallToggle(c, false);
                        }));
                    }
                    string cleanDom = ForensicContextMenuBuilder.CleanDomainToken(c.Domain);
                    if (!string.IsNullOrEmpty(cleanDom))
                    {
                        m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("⛔ Block Website / Domain (" + cleanDom + ")", WidgetTheme.BrushCrimson, true, delegate
                        {
                            HandleForensicsMapBlockOrAllow(cleanDom, true, null);
                        }));
                        m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("✓ Allow Website / Domain (" + cleanDom + ")", WidgetTheme.BrushEmerald, true, delegate
                        {
                            HandleForensicsMapBlockOrAllow(cleanDom, false, null);
                        }));
                    }
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Quick Block IP / CIDR / Domain...", WidgetTheme.BrushCrimson, !string.IsNullOrEmpty(c.RemoteIp), delegate
                    {
                        OpenQuickBlockWindow(c.RemoteIp ?? "");
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Ignore Repetitive UI Noise (Keep WFP & Audit Logs)", WidgetTheme.BrushAmberBright, true, delegate
                    {
                        HandleIgnoreRowClicked(c);
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Remote IP (" + (c.RemoteIp ?? "—") + ")", WidgetTheme.BrushTextPrimary, !string.IsNullOrEmpty(c.RemoteIp), delegate
                    {
                        Clipboard.SetText(c.RemoteIp ?? "");
                        SetFooterNotice("Copied Remote IP -> " + c.RemoteIp);
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Full Flow & TLS Forensic Summary", WidgetTheme.BrushTextSecondary, true, delegate
                    {
                        Clipboard.SetText(string.Format("{0} ({1}) | {2} | SRC {3} -> DST {4} | {5} [{6}] | Cert: {7}",
                            c.ProcessDisplay, c.ProcessId, c.ProcessPath ?? "—", c.SourceEndpoint, c.DestinationEndpoint, c.Domain, c.CountryCode, c.TlsCertBadge));
                        SetFooterNotice("Copied full connection forensic summary to clipboard.");
                    }));
                });

                cm.PlacementTarget = grid;
                cm.Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
        }

        private void AttachBlockedGridContextMenu(DataGrid grid)
        {
            if (grid == null) return;
            grid.MouseRightButtonUp += delegate(object sender, MouseButtonEventArgs e)
            {
                SelectRowUnderRightClick(grid, e);
                FirewallEventRecord b = grid.SelectedItem as FirewallEventRecord;
                if (b == null) return;

                ForensicContextTarget target = new ForensicContextTarget
                {
                    HeaderTitle = string.Format("{0}{1} · {2}",
                        string.IsNullOrEmpty(b.ProcessDisplay) ? "Blocked Event" : b.ProcessDisplay,
                        b.ProcessId > 0 ? (" (PID " + b.ProcessId + ")") : "",
                        !string.IsNullOrEmpty(b.Domain) && b.Domain != "—" ? b.Domain : (b.RemoteIp ?? "Endpoint")),
                    HeaderSubtitle = string.Format("BLOCKED TRAFFIC · {0} · {1}",
                        b.Direction ?? "OUT",
                        b.Reason ?? "Kernel WFP Block"),
                    Pid = b.ProcessId,
                    ProcessOrServiceName = b.ProcessDisplay,
                    ExecutablePath = b.ProcessPath,
                    Domain = b.Domain,
                    RemoteIp = b.RemoteIp,
                    RemotePort = b.RemotePort,
                    CountryCode = b.CountryCode,
                    ModalOwnerWindow = this
                };

                ContextMenu cm = ForensicContextMenuBuilder.CreateUniversalMenu(grid, target, delegate(ContextMenu m)
                {
                    m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("FIREWALL OVERRIDE & CLIPBOARD"));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("⏱ Pause Block for 15 Minutes", WidgetTheme.BrushAmberBright, true, delegate
                    {
                        HandlePauseBlocked15Minutes(b);
                    }));
                    string cleanDom = ForensicContextMenuBuilder.CleanDomainToken(b.Domain);
                    if (!string.IsNullOrEmpty(cleanDom))
                    {
                        m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("✓ Allow Domain (Permanent · " + cleanDom + ")", WidgetTheme.BrushEmerald, true, delegate
                        {
                            AllowFromSelectedBlocked("Domain", 0);
                        }));
                    }
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("✓ Allow IP (Permanent)", WidgetTheme.BrushCyan, !string.IsNullOrEmpty(b.RemoteIp), delegate
                    {
                        AllowFromSelectedBlocked("Ip", 0);
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("✓ Allow Process (Permanent)", WidgetTheme.BrushEmerald, true, delegate
                    {
                        AllowFromSelectedBlocked("Process", 0);
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Ignore Repetitive UI Noise (Keep WFP Blocking Active)", WidgetTheme.BrushTextSecondary, true, delegate
                    {
                        HandleIgnoreRowClicked(b);
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Blocked Remote IP (" + (b.RemoteIp ?? "—") + ")", WidgetTheme.BrushTextPrimary, !string.IsNullOrEmpty(b.RemoteIp), delegate
                    {
                        Clipboard.SetText(b.RemoteIp ?? "");
                        SetFooterNotice("Copied Blocked IP -> " + b.RemoteIp);
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Full Blocked Event Forensic Record", WidgetTheme.BrushTextSecondary, true, delegate
                    {
                        Clipboard.SetText(string.Format("{0} | {1} | {2} (PID {3}) | SRC {4} -> DST {5} | Domain: {6} [{7}] | Reason: {8}",
                            b.TimestampLocal, b.Direction, b.ProcessDisplay, b.ProcessId, b.SourceEndpoint, b.DestinationEndpoint, b.Domain, b.CountryCode, b.Reason));
                        SetFooterNotice("Copied blocked event forensic record to clipboard.");
                    }));
                });

                cm.PlacementTarget = grid;
                cm.Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
        }

        private void AttachLoggingGridContextMenu(DataGrid grid)
        {
            if (grid == null) return;
            grid.MouseRightButtonUp += delegate(object sender, MouseButtonEventArgs e)
            {
                SelectRowUnderRightClick(grid, e);
                ConnectionRecord c = grid.SelectedItem as ConnectionRecord;
                if (c == null) return;

                ForensicContextTarget target = new ForensicContextTarget
                {
                    HeaderTitle = string.Format("{0}{1} · {2}",
                        string.IsNullOrEmpty(c.ProcessDisplay) ? "Logged Flow" : c.ProcessDisplay,
                        c.ProcessId > 0 ? (" (PID " + c.ProcessId + ")") : "",
                        !string.IsNullOrEmpty(c.Domain) && c.Domain != "—" ? c.Domain : (c.RemoteIp ?? "Endpoint")),
                    HeaderSubtitle = string.Format("HISTORICAL LOG · {0} {1} · {2}",
                        c.Direction ?? "OUT",
                        c.ServiceLabel ?? "TCP",
                        c.Verdict ?? "LOGGED"),
                    Pid = c.ProcessId,
                    ProcessOrServiceName = c.ProcessDisplay,
                    ExecutablePath = c.ProcessPath,
                    Domain = c.Domain,
                    RemoteIp = c.RemoteIp,
                    RemotePort = c.RemotePort,
                    CountryCode = c.CountryCode,
                    ModalOwnerWindow = this
                };

                ContextMenu cm = ForensicContextMenuBuilder.CreateUniversalMenu(grid, target, delegate(ContextMenu m)
                {
                    m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("FIREWALL & CLIPBOARD ACTIONS"));
                    string cleanDom = ForensicContextMenuBuilder.CleanDomainToken(c.Domain);
                    if (!string.IsNullOrEmpty(cleanDom))
                    {
                        m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("⛔ Block Website / Domain (" + cleanDom + ")", WidgetTheme.BrushCrimsonBright, true, delegate
                        {
                            HandleForensicsMapBlockOrAllow(cleanDom, true, null);
                        }));
                        m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("✓ Allow Website / Domain (" + cleanDom + ")", WidgetTheme.BrushEmerald, true, delegate
                        {
                            HandleForensicsMapBlockOrAllow(cleanDom, false, null);
                        }));
                    }
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Quick Block Endpoint...", WidgetTheme.BrushCrimson, !string.IsNullOrEmpty(c.RemoteIp), delegate
                    {
                        OpenQuickBlockWindow(c.RemoteIp ?? "");
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Ignore Repetitive UI Noise (Keep WFP & Audit Logs)", WidgetTheme.BrushAmberBright, true, delegate
                    {
                        HandleIgnoreRowClicked(c);
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Remote IP (" + (c.RemoteIp ?? "—") + ")", WidgetTheme.BrushTextPrimary, !string.IsNullOrEmpty(c.RemoteIp), delegate
                    {
                        Clipboard.SetText(c.RemoteIp ?? "");
                        SetFooterNotice("Copied Remote IP -> " + c.RemoteIp);
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Historical Audit Record", WidgetTheme.BrushTextSecondary, true, delegate
                    {
                        Clipboard.SetText(string.Format("{0} | {1} | {2} | {3} (PID {4}) | {5} -> {6} | {7} [{8}] | {9}",
                            c.DateTimeLocal, c.Direction, c.ServiceLabel, c.ProcessDisplay, c.ProcessId, c.SourceEndpoint, c.DestinationEndpoint, c.Domain, c.CountryCode, c.Verdict));
                        SetFooterNotice("Copied historical log record to clipboard.");
                    }));
                });

                cm.PlacementTarget = grid;
                cm.Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
        }

        private void AttachLanGridContextMenu(DataGrid grid)
        {
            if (grid == null) return;
            grid.MouseRightButtonUp += delegate(object sender, MouseButtonEventArgs e)
            {
                SelectRowUnderRightClick(grid, e);
                LanPeerRecord p = grid.SelectedItem as LanPeerRecord;
                if (p == null) return;

                ForensicContextTarget target = new ForensicContextTarget
                {
                    HeaderTitle = (p.PeerIp ?? "LAN Peer") + (!string.IsNullOrEmpty(p.ProcessSummary) && p.ProcessSummary != "—" ? (" · " + p.ProcessSummary) : ""),
                    HeaderSubtitle = string.Format("LOCAL NETWORK · {0} · {1}", p.ScopeBadge ?? "LAN", p.ActiveServices ?? "Peer"),
                    Pid = 0,
                    ProcessOrServiceName = p.ProcessSummary != "—" ? p.ProcessSummary : "",
                    RemoteIp = p.PeerIp,
                    FilterToken = p.PeerIp,
                    ModalOwnerWindow = this
                };

                ContextMenu cm = ForensicContextMenuBuilder.CreateUniversalMenu(grid, target, delegate(ContextMenu m)
                {
                    m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("LAN FIREWALL & CLIPBOARD ACTIONS"));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("⛔ Block LAN Peer Now (" + (p.PeerIp ?? "IP") + ")", WidgetTheme.BrushCrimsonBright, !string.IsNullOrEmpty(p.PeerIp), delegate
                    {
                        HandleConnectionFirewallToggle(p, true);
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("✓ Allow LAN Peer Now (" + (p.PeerIp ?? "IP") + ")", WidgetTheme.BrushEmerald, !string.IsNullOrEmpty(p.PeerIp), delegate
                    {
                        HandleConnectionFirewallToggle(p, false);
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("⏱ Pause Block for 15 Minutes", WidgetTheme.BrushAmberBright, !string.IsNullOrEmpty(p.PeerIp), delegate
                    {
                        HandlePauseBlocked15Minutes(p);
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Quick Block Peer IP...", WidgetTheme.BrushCrimson, !string.IsNullOrEmpty(p.PeerIp), delegate
                    {
                        OpenQuickBlockWindow(p.PeerIp ?? "");
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Ignore Repetitive UI Noise (Keep WFP & Audit Logs)", WidgetTheme.BrushTextSecondary, !string.IsNullOrEmpty(p.PeerIp), delegate
                    {
                        HandleIgnoreRowClicked(p);
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Peer IP & MAC (" + (p.PeerIp ?? "") + ")", WidgetTheme.BrushCyan, true, delegate
                    {
                        Clipboard.SetText((p.PeerIp ?? "") + " | " + (p.MacAddress ?? ""));
                        SetFooterNotice("Copied LAN Peer IP & MAC to clipboard.");
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Full LAN Peer Summary", WidgetTheme.BrushTextSecondary, true, delegate
                    {
                        Clipboard.SetText(string.Format("{0} | {1} | {2} | Services: {3} | Process: {4} | NIC: {5} [{6}] | MAC: {7}",
                            p.PeerIp, p.ScopeBadge, p.NeighborState, p.ActiveServices, p.ProcessSummary, p.InterfaceName, p.FirewallProfile, p.MacAddress));
                        SetFooterNotice("Copied full LAN peer summary to clipboard.");
                    }));
                });

                cm.PlacementTarget = grid;
                cm.Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
        }

        // --- TAB 8: IGNORED UI NOISE SUPPRESSION ---
        private Grid BuildIgnoredPanel()
        {
            Grid panel = new Grid();
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            panel.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            Border hdrCard = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 0, 0, 7)
            };
            _ignoredSummaryText = WidgetTheme.MakeSingleLineText(
                "Ignored UI Noise Rules — Mutes repetitive background telemetry & unread alert badges while keeping 100% of Kernel WFP enforcement & disk audit logging active",
                11.2, FontWeights.SemiBold, WidgetTheme.BrushAmber, WidgetTheme.FontUi);
            hdrCard.Child = _ignoredSummaryText;
            Grid.SetRow(hdrCard, 0);
            panel.Children.Add(hdrCard);

            _ignoredGrid = new DataGrid();
            RegisterSortableAutoGrid(_ignoredGrid);
            _ignoredGrid.Columns.Add(WidgetTheme.MakeAutoCol("ID", "Id", true, 74, 110));
            _ignoredGrid.Columns.Add(WidgetTheme.MakeAutoCol("Scope", "Scope", true, 120, 175));
            _ignoredGrid.Columns.Add(WidgetTheme.MakeAutoCol("Process", "ProcessName", false, 120, 240));
            _ignoredGrid.Columns.Add(WidgetTheme.MakeAutoCol("Muted Target (Domain / IP:Port)", "TargetValue", true, 185, 380));
            _ignoredGrid.Columns.Add(WidgetTheme.MakeAutoCol("Muted Hits", "SuppressedCount", true, 86, 130));
            DataGridTextColumn igCreatedCol = WidgetTheme.MakeAutoCol("Created", "DisplayCreated", true, 146, 210);
            igCreatedCol.SortMemberPath = "CreatedLocal";
            _ignoredGrid.Columns.Add(igCreatedCol);
            _ignoredGrid.Columns.Add(WidgetTheme.MakeAutoCol("Enforcement Status", "Note", false, 180, 380));
            WidgetTheme.RegisterTableColumnManager(_ignoredGrid, "main.ignored");
            AttachIgnoredGridContextMenu(_ignoredGrid);
            Grid.SetRow(_ignoredGrid, 1);
            panel.Children.Add(_ignoredGrid);

            StackPanel bar = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 7, 0, 0) };

            _ignoreScopeCycleBtn = WidgetTheme.MakeTacticalButton("Default Ignore Scope: Auto", WidgetTheme.BrushCyan, WidgetTheme.BrushInputBg, WidgetTheme.BrushBorder, new Thickness(10, 4, 10, 4));
            _ignoreScopeCycleBtn.Margin = new Thickness(0, 0, 8, 0);
            _ignoreScopeCycleBtn.ToolTip = "Cycle default scope used when clicking 1-Click Ignore (Auto automatically falls back to Domain for PID 0 / System socket teardowns)";
            _ignoreScopeCycleBtn.Click += delegate
            {
                _ignoreScopeIdx = (_ignoreScopeIdx + 1) % IgnoreScopes.Length;
                RebuildSelectorLabel(_ignoreScopeCycleBtn, "Default Ignore Scope: " + IgnoreScopes[_ignoreScopeIdx]);
            };

            Button restoreBtn = WidgetTheme.MakeTacticalButton("Unignore / Restore Selected", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(12, 4, 12, 4));
            restoreBtn.Click += delegate
            {
                IgnoreRuleEntry sel = _ignoredGrid.SelectedItem as IgnoreRuleEntry;
                if (sel == null)
                {
                    SetFooterNotice("Select an ignored rule row first to restore.");
                    return;
                }
                SendMutatingCommandWithAdminPrompt(
                    "Unignore UI mute rule: " + sel.TargetValue,
                    new IpcRequest { Command = "REMOVE_IGNORE_RULE", Key = sel.Id },
                    delegate(IpcResponse r)
                    {
                        if (r != null && r.Snapshot != null) _lastSnapshot = r.Snapshot;
                        ApplySnapshotToUi();
                        if (r != null && !string.IsNullOrEmpty(r.Message)) SetFooterNotice(r.Message);
                    },
                    null);
            };

            bar.Children.Add(_ignoreScopeCycleBtn);
            restoreBtn.Margin = new Thickness(0, 0, 8, 0);
            bar.Children.Add(restoreBtn);
            bar.Children.Add(WidgetTheme.MakeEditColumnsButton(delegate { return _ignoredGrid; }, SetFooterNotice, new Thickness(9, 4, 9, 4)));
            Grid.SetRow(bar, 2);
            panel.Children.Add(bar);

            return panel;
        }

        // =====================================================================
        // UNIVERSAL FORENSIC RIGHT-CLICK HOST & REMAINING TABLE CONTEXT MENUS
        // =====================================================================

        public int GetActiveLicenseTierLevelForContextMenu()
        {
            return _activeLicenseTierLevel;
        }

        public bool IsPermissionAllowedForContextMenu(string permissionId)
        {
            return IsPermissionAllowedInUi(permissionId);
        }

        public bool IsLicenseTierAllowedInUi(int requiredTier)
        {
            if (_isFullLicenseLocked) return false;
            return _activeLicenseTierLevel <= 0 || _activeLicenseTierLevel >= requiredTier;
        }

        public bool IsLlmActiveForContextMenu()
        {
            return IsLlmActivatedNow();
        }

        public TelemetrySnapshot GetLatestSnapshotForContextMenu()
        {
            return _lastSnapshot;
        }

        private void EnsureMainConsoleVisibleForPivot(Window sourceWindow)
        {
            LiveMapPopoutWindow pop = sourceWindow as LiveMapPopoutWindow;
            if (pop != null && pop.IsLoaded)
            {
                try { pop.MinimizeCleanlyForConsolePivot(); } catch { }
            }
            if (_isBannerMode || _isHiddenInTray || !IsVisible)
            {
                ExpandToMainWindow();
            }
            else if (!IsActive)
            {
                try { Activate(); } catch { }
            }
        }

        public void PivotToNetworkTrafficForensics(int pid, string processOrService, string executablePath, string filterFallback, Window sourceWindow)
        {
            EnsureMainConsoleVisibleForPivot(sourceWindow);
            string targetName = !string.IsNullOrWhiteSpace(processOrService) ? processOrService : (filterFallback ?? "");
            InvestigateProcessAndOpenForensics(pid, targetName, executablePath ?? "");
        }

        public void PivotToLocalSystemForensics(int pid, string processOrService, string remoteIp, Window sourceWindow)
        {
            if (!IsLicenseTierAllowedInUi(2) || !IsPermissionAllowedInUi(PermissionCatalog.PageForensicsLocal))
            {
                SetFooterNotice("Access denied: Local System & Access Topology Analysis is restricted for your account.");
                return;
            }
            EnsureMainConsoleVisibleForPivot(sourceWindow);
            SelectTab(5);
            SwitchTrafficAnalysisSubView(1, false);
            if (_accessWorkspace != null)
            {
                _accessWorkspace.RequestQueryNow(false);
            }
            string noteTarget = !string.IsNullOrEmpty(processOrService)
                ? processOrService
                : (!string.IsNullOrEmpty(remoteIp) ? remoteIp : "Local Host");
            SetFooterNotice("Opened Local System & Access Topology Analysis (" + noteTarget + ").");
        }

        public void PivotToDataTrackerForensics(string filterToken, string interfaceNameOptional, Window sourceWindow)
        {
            if (!IsLicenseTierAllowedInUi(2) || !IsPermissionAllowedInUi(PermissionCatalog.PageForensicsTracker))
            {
                SetFooterNotice("Access denied: Data Tracker Forensics is restricted for your account.");
                return;
            }
            EnsureMainConsoleVisibleForPivot(sourceWindow);
            SelectTab(5);
            SwitchTrafficAnalysisSubView(2, false);
            if (_forensicTransferPanel != null)
            {
                if (!string.IsNullOrWhiteSpace(interfaceNameOptional))
                {
                    _forensicTransferPanel.SelectInterfaceFilterAndQuery(interfaceNameOptional);
                }
                else
                {
                    _forensicTransferPanel.FilterAndQueryBySearchToken(filterToken);
                }
            }
            SetFooterNotice(!string.IsNullOrWhiteSpace(filterToken)
                ? ("Filtered Data Tracker to '" + filterToken + "' — click Clear to view all transfers.")
                : "Opened Data Tracker throughput & socket history.");
        }

        public void PivotToForensicHeatmap(int modeIndex, string filterToken, string label, string countryIsoOptional, Window sourceWindow)
        {
            if (!IsLicenseTierAllowedInUi(2) || !IsPermissionAllowedInUi(PermissionCatalog.PageForensicsHeatmaps))
            {
                SetFooterNotice("Access denied: Forensic Heatmaps are restricted for your account.");
                return;
            }
            EnsureMainConsoleVisibleForPivot(sourceWindow);
            SelectTab(5);
            SwitchTrafficAnalysisSubView(3, false);
            if (_forensicHeatmapsWorkspace != null)
            {
                _forensicHeatmapsWorkspace.OpenHeatmapModeWithOptionalFilter(modeIndex, filterToken, label, countryIsoOptional);
            }
        }

        public void RunOpenSslCertificateCheck(string domain, string remoteIp, int remotePort, string processName, Window modalOwner)
        {
            string cleanHost = ForensicContextMenuBuilder.CleanDomainToken(domain);
            string targetIp = (remoteIp ?? "").Trim();
            if (string.IsNullOrEmpty(targetIp)) targetIp = cleanHost;
            if (string.IsNullOrEmpty(targetIp) && string.IsNullOrEmpty(cleanHost))
            {
                SetFooterNotice("No remote domain or IP endpoint available for OpenSSL TLS X.509 inspection.");
                return;
            }
            int port = remotePort > 0 && remotePort <= 65535 ? remotePort : 443;

            Func<IpcRequest, IpcResponse> ipcBridge = delegate(IpcRequest req)
            {
                IpcResponse resp = SendBackendCommand(req);
                if (resp != null && resp.Snapshot != null)
                {
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        _lastSnapshot = resp.Snapshot;
                        ApplySnapshotToUi();
                    }));
                }
                return resp;
            };

            Window ownerWin = (modalOwner != null && modalOwner.IsVisible)
                ? modalOwner
                : (IsVisible ? this : null);
            CertificateDetailsWindow win = new CertificateDetailsWindow(
                ownerWin,
                ipcBridge,
                cleanHost,
                processName ?? "",
                targetIp,
                port,
                null);
            win.Show();
            try { win.Activate(); } catch { }
            SetFooterNotice("Running OpenSSL TLS X.509 certificate inspection on " + (!string.IsNullOrEmpty(cleanHost) ? cleanHost : targetIp) + ":" + port + "...");
        }

        public void RunVirusTotalBinaryCheck(string resolvedFilePath, string displayTarget, Window modalOwner)
        {
            if (string.IsNullOrWhiteSpace(resolvedFilePath) || !File.Exists(resolvedFilePath))
            {
                SetFooterNotice("Local binary file could not be resolved on disk for VirusTotal hashing.");
                return;
            }
            Window ownerWin = (modalOwner != null && modalOwner.IsVisible)
                ? modalOwner
                : (IsVisible ? this : null);
            VirusTotalWindow vtWin = new VirusTotalWindow(ownerWin, resolvedFilePath, null);
            vtWin.Show();
            try { vtWin.Activate(); } catch { }
            SetFooterNotice("Opened VirusTotal SHA-256 & multi-engine binary verification for " + System.IO.Path.GetFileName(resolvedFilePath) + ".");
        }

        public void RunCompleteLlmForensicAnalysis(int pid, string processOrService, string remoteIp, string domain, string binaryPath, Window sourceWindow)
        {
            if (!IsLlmActivatedNow())
            {
                SetFooterNotice("Activate LLM in Settings -> LLM Engine & Local GGUF to run neural multi-agent analysis.");
                return;
            }
            EnsureMainConsoleVisibleForPivot(sourceWindow);
            AskLlmAnalystAndOpenDiscoveryMap(pid, processOrService ?? "", remoteIp ?? "", domain ?? "");
        }

        private void AttachIgnoredGridContextMenu(DataGrid grid)
        {
            if (grid == null) return;
            grid.MouseDoubleClick += delegate(object sender, MouseButtonEventArgs e)
            {
                if (ForensicContextMenuBuilder.IsInteractiveButtonOrColumnHeader(e.OriginalSource as DependencyObject)) return;
                if (!IsLicenseTierAllowedInUi(2)) return;
                IgnoreRuleEntry sel = grid.SelectedItem as IgnoreRuleEntry;
                if (sel != null)
                {
                    string proc = (!string.IsNullOrEmpty(sel.ProcessName) && sel.ProcessName != "*") ? sel.ProcessName : (sel.TargetValue ?? "");
                    InvestigateProcessAndOpenForensics(0, proc, "");
                }
            };
            grid.MouseRightButtonUp += delegate(object sender, MouseButtonEventArgs e)
            {
                SelectRowUnderRightClick(grid, e);
                IgnoreRuleEntry ir = grid.SelectedItem as IgnoreRuleEntry;
                if (ir == null) return;

                string proc = (!string.IsNullOrEmpty(ir.ProcessName) && ir.ProcessName != "*") ? ir.ProcessName : "";
                string dom = ForensicContextMenuBuilder.CleanDomainToken(ir.TargetValue);
                string ip;
                int port;
                ForensicContextMenuBuilder.ExtractCleanIpAndPort(ir.TargetValue, 0, out ip, out port);

                ForensicContextTarget target = new ForensicContextTarget
                {
                    HeaderTitle = (!string.IsNullOrEmpty(proc) ? (proc + " -> ") : "") + (ir.TargetValue ?? "Ignored Rule"),
                    HeaderSubtitle = string.Format("IGNORED UI NOISE RULE · {0} · {1:N0} Muted Hits", ir.Scope ?? "Rule", ir.SuppressedCount),
                    ProcessOrServiceName = proc,
                    Domain = dom,
                    RemoteIp = ip,
                    RemotePort = port,
                    FilterToken = !string.IsNullOrEmpty(dom) ? dom : (!string.IsNullOrEmpty(ip) ? ip : proc),
                    ModalOwnerWindow = this
                };

                ContextMenu cm = ForensicContextMenuBuilder.CreateUniversalMenu(grid, target, delegate(ContextMenu m)
                {
                    m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("MUTE RULE & CLIPBOARD"));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("✓ Unignore / Restore Rule to Live & Blocked Views", WidgetTheme.BrushEmerald, true, delegate
                    {
                        SendMutatingCommandWithAdminPrompt(
                            "Unignore UI mute rule: " + ir.TargetValue,
                            new IpcRequest { Command = "REMOVE_IGNORE_RULE", Key = ir.Id },
                            delegate(IpcResponse r)
                            {
                                if (r != null && r.Snapshot != null) _lastSnapshot = r.Snapshot;
                                ApplySnapshotToUi();
                                if (r != null && !string.IsNullOrEmpty(r.Message)) SetFooterNotice(r.Message);
                            },
                            null);
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Ignored Target (" + (ir.TargetValue ?? "—") + ")", WidgetTheme.BrushTextPrimary, true, delegate
                    {
                        Clipboard.SetText(ir.TargetValue ?? "");
                        SetFooterNotice("Copied ignored rule target -> " + ir.TargetValue);
                    }));
                });

                cm.PlacementTarget = grid;
                cm.Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
        }

        private void AttachAllowlistGridContextMenu(DataGrid grid)
        {
            if (grid == null) return;
            grid.MouseDoubleClick += delegate(object sender, MouseButtonEventArgs e)
            {
                if (ForensicContextMenuBuilder.IsInteractiveButtonOrColumnHeader(e.OriginalSource as DependencyObject)) return;
                if (!IsLicenseTierAllowedInUi(2)) return;
                AllowlistRow sel = grid.SelectedItem as AllowlistRow;
                if (sel != null && !string.IsNullOrEmpty(sel.Value))
                {
                    bool isProc = sel.Kind != null && sel.Kind.IndexOf("Process", StringComparison.OrdinalIgnoreCase) >= 0;
                    InvestigateProcessAndOpenForensics(0, isProc ? System.IO.Path.GetFileName(sel.Value) : sel.Value, isProc ? sel.Value : "");
                }
            };
            grid.MouseRightButtonUp += delegate(object sender, MouseButtonEventArgs e)
            {
                SelectRowUnderRightClick(grid, e);
                AllowlistRow row = grid.SelectedItem as AllowlistRow;
                if (row == null) return;

                bool isProc = row.Kind != null && row.Kind.IndexOf("Process", StringComparison.OrdinalIgnoreCase) >= 0;
                string dom = !isProc ? ForensicContextMenuBuilder.CleanDomainToken(row.Value) : "";
                string ip = "";
                int port = 0;
                if (!isProc && string.IsNullOrEmpty(dom))
                {
                    ForensicContextMenuBuilder.ExtractCleanIpAndPort(row.Value, 0, out ip, out port);
                }

                ForensicContextTarget target = new ForensicContextTarget
                {
                    HeaderTitle = (row.Kind ?? "Rule") + " · " + (row.Value ?? ""),
                    HeaderSubtitle = string.Format("POLICY RULE · {0} · {1}", row.ExpiryLabel ?? "Permanent", row.Note ?? "Active"),
                    ProcessOrServiceName = isProc ? System.IO.Path.GetFileName(row.Value ?? "") : "",
                    ExecutablePath = isProc ? (row.Value ?? "") : "",
                    Domain = dom,
                    RemoteIp = ip,
                    RemotePort = port,
                    FilterToken = row.Value ?? "",
                    ModalOwnerWindow = this
                };

                ContextMenu cm = ForensicContextMenuBuilder.CreateUniversalMenu(grid, target, delegate(ContextMenu m)
                {
                    m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("POLICY RULE MANAGEMENT"));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("🗑 Remove Selected Policy Rule", WidgetTheme.BrushCrimsonBright, true, delegate
                    {
                        OnRemoveAllowClicked(grid, new RoutedEventArgs());
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Rule Value (" + (row.Value ?? "") + ")", WidgetTheme.BrushTextPrimary, true, delegate
                    {
                        Clipboard.SetText(row.Value ?? "");
                        SetFooterNotice("Copied rule target -> " + row.Value);
                    }));
                });

                cm.PlacementTarget = grid;
                cm.Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
        }

        private void AttachCountryPolicyGridContextMenu(DataGrid grid)
        {
            if (grid == null) return;
            grid.MouseDoubleClick += delegate(object sender, MouseButtonEventArgs e)
            {
                if (ForensicContextMenuBuilder.IsInteractiveButtonOrColumnHeader(e.OriginalSource as DependencyObject)) return;
                if (!IsLicenseTierAllowedInUi(2)) return;
                CountryPolicyRow sel = grid.SelectedItem as CountryPolicyRow;
                if (sel != null && !string.IsNullOrEmpty(sel.Code))
                {
                    PivotToForensicHeatmap(0, "", sel.Name, sel.Code, this);
                }
            };
            grid.MouseRightButtonUp += delegate(object sender, MouseButtonEventArgs e)
            {
                SelectRowUnderRightClick(grid, e);
                CountryPolicyRow row = grid.SelectedItem as CountryPolicyRow;
                if (row == null) return;

                ForensicContextTarget target = new ForensicContextTarget
                {
                    HeaderTitle = (row.Name ?? row.Code) + " (" + (row.Code ?? "--") + ")",
                    HeaderSubtitle = string.Format("GEOIP POLICY · {0} · {1}", row.GroupLabel ?? "Region", row.ActiveStatusLabel ?? "TRACKED"),
                    CountryCode = row.Code,
                    FilterToken = row.Name,
                    ModalOwnerWindow = this
                };

                ContextMenu cm = ForensicContextMenuBuilder.CreateUniversalMenu(grid, target, delegate(ContextMenu m)
                {
                    m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("SOVEREIGN POLICY CONTROLS"));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                        row.IsBlocked
                            ? ("✓ Switch " + row.Name + " (" + row.Code + ") to Tracked Only")
                            : ("⛔ Block " + row.Name + " (" + row.Code + ") in Kernel WFP"),
                        row.IsBlocked ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCrimsonBright,
                        true,
                        delegate { OnToggleSelectedCountryClicked(grid, new RoutedEventArgs()); }));
                    if (row.IsCustomAdded)
                    {
                        m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("🗑 Remove Custom Region (" + row.Code + ")", WidgetTheme.BrushGentleOrange, true, delegate
                        {
                            OnRemoveSelectedCountryClicked(grid, new RoutedEventArgs());
                        }));
                    }
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Country Policy Row", WidgetTheme.BrushTextPrimary, true, delegate
                    {
                        Clipboard.SetText(string.Format("{0} ({1}) | {2} | {3} | {4}", row.Name, row.Code, row.GroupLabel, row.DefaultPolicyLabel, row.ActiveStatusLabel));
                        SetFooterNotice("Copied country policy row for " + row.Name + ".");
                    }));
                });

                cm.PlacementTarget = grid;
                cm.Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
        }

        private void AttachAboutInterfacesGridContextMenu(DataGrid grid)
        {
            if (grid == null) return;
            grid.MouseRightButtonUp += delegate(object sender, MouseButtonEventArgs e)
            {
                SelectRowUnderRightClick(grid, e);
                NetworkInterfaceDetailInfo nic = grid.SelectedItem as NetworkInterfaceDetailInfo;
                if (nic == null) return;

                ForensicContextTarget target = new ForensicContextTarget
                {
                    HeaderTitle = (nic.Name ?? "Interface") + " · " + (nic.IpDisplay ?? "—"),
                    HeaderSubtitle = string.Format("NETWORK ADAPTER · {0} · MAC {1}", nic.ConnectionType ?? "NIC", nic.MacAddress ?? "—"),
                    FilterToken = nic.Name,
                    ModalOwnerWindow = this
                };

                ContextMenu cm = ForensicContextMenuBuilder.CreateUniversalMenu(grid, target, delegate(ContextMenu m)
                {
                    m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("ADAPTER TELEMETRY & CLIPBOARD"));
                    if (IsLicenseTierAllowedInUi(2))
                    {
                        m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("⇅ Inspect Adapter in Data Tracker (" + (nic.Name ?? "NIC") + ")", WidgetTheme.BrushEmerald, !string.IsNullOrEmpty(nic.Name), delegate
                        {
                            OpenForensicDataTransferHistoryForInterface(nic.Name);
                        }));
                    }
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Adapter IP & MAC (" + (nic.IpDisplay ?? "—") + " · " + (nic.MacAddress ?? "—") + ")", WidgetTheme.BrushTextPrimary, true, delegate
                    {
                        Clipboard.SetText(string.Format("{0} | IP={1} | MAC={2} | Speed={3} | {4}", nic.Name, nic.IpDisplay, nic.MacAddress, nic.SpeedDisplay, nic.Description));
                        SetFooterNotice("Copied adapter IP, MAC, and hardware details to clipboard.");
                    }));
                });

                cm.PlacementTarget = grid;
                cm.Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
        }

        public void HandleIgnoreRowClicked(object rowItem)
        {
            int pid = 0;
            string procDisp = "";
            string remoteIp = "";
            int remotePort = 0;
            string domain = "";

            ConnectionRecord conn = rowItem as ConnectionRecord;
            if (conn != null)
            {
                pid = conn.ProcessId;
                procDisp = conn.ProcessDisplay ?? "";
                remoteIp = conn.RemoteIp ?? "";
                remotePort = conn.RemotePort;
                domain = conn.Domain ?? "";
            }
            else
            {
                FirewallEventRecord ev = rowItem as FirewallEventRecord;
                if (ev != null)
                {
                    pid = ev.ProcessId;
                    procDisp = ev.ProcessDisplay ?? "";
                    remoteIp = ev.RemoteIp ?? "";
                    remotePort = ev.RemotePort;
                    domain = ev.Domain ?? "";
                }
                else
                {
                    LanPeerRecord lp = rowItem as LanPeerRecord;
                    if (lp != null)
                    {
                        pid = 0;
                        procDisp = (lp.ProcessSummary == "—") ? "" : (lp.ProcessSummary ?? "");
                        remoteIp = lp.PeerIp ?? "";
                        remotePort = 0;
                        domain = "";
                    }
                }
            }

            if (string.IsNullOrEmpty(remoteIp) && string.IsNullOrEmpty(domain))
            {
                SetFooterNotice("Selected row does not have a valid domain or IP endpoint to ignore.");
                return;
            }

            string reqScope = IgnoreScopes[_ignoreScopeIdx];
            if (string.Equals(reqScope, "Auto", StringComparison.OrdinalIgnoreCase)) reqScope = "";

            string label = SecurityPolicyConfig.IsCleanTrackableDomain(domain) ? domain : remoteIp;
            SendMutatingCommandWithAdminPrompt(
                "Ignore repetitive UI noise (" + label + ")",
                new IpcRequest
                {
                    Command = "ADD_IGNORE_RULE",
                    Minutes = pid,
                    Key = procDisp,
                    Value = remoteIp,
                    ServiceFilter = remotePort.ToString(),
                    DomainFilter = domain,
                    Extra = reqScope
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.Snapshot != null) _lastSnapshot = r.Snapshot;
                    ApplySnapshotToUi();
                    if (_activeTabIndex == 2 && !_loggingShowcaseLocked)
                    {
                        ExecuteLogScan();
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void OnAckAlertsClicked()
        {
            if (IsConsoleLockedAtAuthGate) return;
            ClearMinimizedBlockFlashAlert();
            string optimisticIso = DateTime.UtcNow.ToString("o");
            if (_lastSnapshot != null)
            {
                _lastSnapshot.LastAckUtcIso = optimisticIso;
                if (_lastSnapshot.Policy != null) _lastSnapshot.Policy.LastAckUtcIso = optimisticIso;
                _lastSnapshot.UnackedBlockedOutbound = 0;
                _lastSnapshot.UnackedBlockedInbound = 0;
                if (_lastSnapshot.RecentBlockedEvents != null)
                {
                    for (int i = 0; i < _lastSnapshot.RecentBlockedEvents.Count; i++)
                    {
                        if (_lastSnapshot.RecentBlockedEvents[i] != null)
                        {
                            _lastSnapshot.RecentBlockedEvents[i].IsAcked = true;
                        }
                    }
                }
            }
            _showAckedBlockedHistory = false;
            if (_chkShowAckedHistory != null)
            {
                _suppressCheckEvents = true;
                _chkShowAckedHistory.IsChecked = false;
                _suppressCheckEvents = false;
            }
            ApplySnapshotToUi();
            SetFooterNotice("Acknowledged all unread blocked alerts (" + DateTime.Now.ToString("HH:mm:ss") + ") — Toggle \"Show Ack'd History\" anytime to inspect previous events.");

            System.Threading.ThreadPool.QueueUserWorkItem(delegate
            {
                IpcResponse r = null;
                try
                {
                    r = SendPriorityBackendCommandOffLock(new IpcRequest { Command = "ACK_ALERTS" }, 4000);
                }
                catch { }

                if (r != null && r.Ok && r.Snapshot != null)
                {
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (_forceExit) return;
                        _lastSnapshot = r.Snapshot;
                        ApplySnapshotToUi();
                        if (!string.IsNullOrEmpty(r.Message))
                        {
                            SetFooterNotice(r.Message + " — Toggle \"Show Ack'd History\" anytime to inspect previous events.");
                        }
                    }));
                }
            });
        }

        // --- TAB 2: LOGGING PAGE WITH PINNED / COLLAPSIBLE BLUE TEAM DROP-DOWN ROW ---
        private Grid BuildLoggingPanel()
        {
            Grid panel = new Grid();
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 0: Pinned/Collapsible Drop-Down Filter Bar
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 1: Locked Centered Firewall Action Bar
            panel.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // 2: Logs DataGrid
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 3: Summary & Export / Clear

            Grid filterHost = new Grid { Margin = new Thickness(0, 0, 0, 7) };

            // Collapsed indicator bar (shown when unpinned & hidden — displays small down-arrow ▼ indicator)
            _logFilterCollapsedBar = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 5, 10, 5),
                Cursor = Cursors.Hand,
                Visibility = Visibility.Collapsed
            };
            Grid collapsedGrid = new Grid();
            collapsedGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            collapsedGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            collapsedGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock downArrowGlyph = WidgetTheme.MakeSingleLineText("▼  ", 11.5, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            Grid.SetColumn(downArrowGlyph, 0);
            collapsedGrid.Children.Add(downArrowGlyph);

            TextBlock collapsedHint = WidgetTheme.MakeSingleLineText(
                "Blue Team Search & History Filters Hidden — click ▼ to drop down Date Range, Services, DST & DOMAIN scanner",
                11.3, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            Grid.SetColumn(collapsedHint, 1);
            collapsedGrid.Children.Add(collapsedHint);

            Button rePinFromCollapsedBtn = WidgetTheme.MakeTacticalButton("📌 Pin Open", WidgetTheme.BrushEmerald, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            rePinFromCollapsedBtn.MinHeight = 22;
            rePinFromCollapsedBtn.Click += delegate(object s, RoutedEventArgs e)
            {
                e.Handled = true;
                _isLogFilterPinned = true;
                _isLogFilterExpanded = true;
                SyncLogFilterPinState();
            };
            Grid.SetColumn(rePinFromCollapsedBtn, 2);
            collapsedGrid.Children.Add(rePinFromCollapsedBtn);

            _logFilterCollapsedBar.Child = collapsedGrid;
            _logFilterCollapsedBar.MouseLeftButtonDown += delegate
            {
                _isLogFilterExpanded = true;
                SyncLogFilterPinState();
            };
            filterHost.Children.Add(_logFilterCollapsedBar);

            // Expanded Blue Team Drop-Down Search Card (Pinned & Open by default!)
            _logFilterExpandedCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(11, 8, 11, 8),
                Visibility = Visibility.Visible
            };

            StackPanel filterStack = new StackPanel();

            // Header bar with Pin icon
            Grid barHeader = new Grid { Margin = new Thickness(0, 0, 0, 7) };
            barHeader.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            barHeader.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            barHeader.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock barTitle = WidgetTheme.MakeSingleLineText(
                "BLUE TEAM LOG SCANNER  ·  DATE RANGE, SERVICES, DST, DOMAIN & TIME HISTORY",
                11.2, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            Grid.SetColumn(barTitle, 0);
            barHeader.Children.Add(barTitle);

            _logHideBtn = WidgetTheme.MakeTacticalButton("▲ Hide", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            _logHideBtn.MinHeight = 22;
            _logHideBtn.Margin = new Thickness(0, 0, 6, 0);
            _logHideBtn.Visibility = Visibility.Collapsed;
            _logHideBtn.Click += delegate
            {
                _isLogFilterExpanded = false;
                SyncLogFilterPinState();
            };
            Grid.SetColumn(_logHideBtn, 1);
            barHeader.Children.Add(_logHideBtn);

            _logPinBtn = WidgetTheme.MakeTacticalButton("📌 Pinned", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(9, 2, 9, 2));
            _logPinBtn.MinHeight = 22;
            _logPinBtn.ToolTip = "Pinned open by default — click to unpin and collapse filter bar";
            _logPinBtn.Click += delegate
            {
                if (_isLogFilterPinned)
                {
                    // Unpin -> collapse to show the small down-arrow indicator
                    _isLogFilterPinned = false;
                    _isLogFilterExpanded = false;
                }
                else
                {
                    _isLogFilterPinned = true;
                    _isLogFilterExpanded = true;
                }
                SyncLogFilterPinState();
            };
            Grid.SetColumn(_logPinBtn, 2);
            barHeader.Children.Add(_logPinBtn);
            filterStack.Children.Add(barHeader);

            // Row 1: Date Range (From / To) + Services + DST + DOMAIN + Process
            Grid fRow1 = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(154) }); // From
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(154) }); // To
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(138) }); // Services
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) }); // DST
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) }); // DOMAIN
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.9, GridUnitType.Star) }); // Process

            DateTime initNowUtc = DateTime.UtcNow;
            AddInlineLabel(fRow1, 0, "From:");
            _logFromBox = MakeLogInputBox(UserDisplaySettings.Current.FormatDateTime(initNowUtc.AddHours(-12)), "Start Date/Time (12 Hours default) or empty");
            Grid.SetColumn(_logFromBox, 1);
            fRow1.Children.Add(_logFromBox);

            AddInlineLabel(fRow1, 2, "To:");
            _logToBox = MakeLogInputBox(UserDisplaySettings.Current.FormatDateTime(initNowUtc), "End Date/Time (12 Hours default) or empty");
            Grid.SetColumn(_logToBox, 3);
            fRow1.Children.Add(_logToBox);

            AddInlineLabel(fRow1, 4, "Services:");
            _logServiceCombo = MakeDarkEditableCombo(new string[]
            {
                "All Services",
                "HTTPS (443)",
                "HTTP (80)",
                "DNS (53)",
                "SSH (22)",
                "SMB (445)",
                "RDP (3389)",
                "WINRM (5985)",
                "POSTGRES (5432)",
                "SMTP (25)",
                "TCP",
                "UDP"
            }, "Filter by service name, protocol, or port (e.g. HTTPS, DNS, 443, 22)");
            _logServiceCombo.SelectionChanged += delegate { if (IsLoaded) ExecuteLogScan(); };
            Grid.SetColumn(_logServiceCombo, 5);
            fRow1.Children.Add(_logServiceCombo);

            AddInlineLabel(fRow1, 6, "DST:");
            _logDstBox = MakeLogInputBox("", "Destination IP, CIDR (203.0.113.0/24), IP range, or IP:Port");
            Grid.SetColumn(_logDstBox, 7);
            fRow1.Children.Add(_logDstBox);

            AddInlineLabel(fRow1, 8, "DOMAIN:");
            _logDomainBox = MakeLogInputBox("", "Domain, hostname, or TLD (e.g. example.com, .ru)");
            Grid.SetColumn(_logDomainBox, 9);
            fRow1.Children.Add(_logDomainBox);

            AddInlineLabel(fRow1, 10, "Proc:");
            _logProcessBox = MakeLogInputBox("", "Process name or PID (e.g. chrome.exe, 9840)");
            Grid.SetColumn(_logProcessBox, 11);
            fRow1.Children.Add(_logProcessBox);

            filterStack.Children.Add(fRow1);

            // Row 2: Timeframe Drop-Down List (12 Hours Default) + Verdict / Dir + Scan / Reset
            Grid fRow2 = new Grid();
            fRow2.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fRow2.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            fRow2.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock histLbl = WidgetTheme.MakeSingleLineText("Timeframe:", 11.0, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            histLbl.Margin = new Thickness(0, 0, 6, 0);
            histLbl.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(histLbl, 0);
            fRow2.Children.Add(histLbl);

            StackPanel tfHost = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _logTimeframeCombo = WidgetTheme.MakeDarkComboBox(false, "Select traffic history timeframe (12 Hours default) or Custom Range...");
            _logTimeframeCombo.Width = 175.0;
            _logTimeframeCombo.MinHeight = 24.0;
            WidgetTheme.StandardTimeframeComboItem[] logPresets = new WidgetTheme.StandardTimeframeComboItem[]
            {
                new WidgetTheme.StandardTimeframeComboItem { Key = "1h", Label = "1 Hour" },
                new WidgetTheme.StandardTimeframeComboItem { Key = "3h", Label = "3 Hours" },
                new WidgetTheme.StandardTimeframeComboItem { Key = "6h", Label = "6 Hours" },
                new WidgetTheme.StandardTimeframeComboItem { Key = "12h", Label = "12 Hours (Default)" },
                new WidgetTheme.StandardTimeframeComboItem { Key = "24h", Label = "24 Hours" },
                new WidgetTheme.StandardTimeframeComboItem { Key = "48h", Label = "48 Hours" },
                new WidgetTheme.StandardTimeframeComboItem { Key = "72h", Label = "72 Hours" },
                new WidgetTheme.StandardTimeframeComboItem { Key = "Today", Label = "Today" },
                new WidgetTheme.StandardTimeframeComboItem { Key = "Yesterday", Label = "Yesterday" },
                new WidgetTheme.StandardTimeframeComboItem { Key = "3d", Label = "3 Days" },
                new WidgetTheme.StandardTimeframeComboItem { Key = "7d", Label = "7 Days" },
                new WidgetTheme.StandardTimeframeComboItem { Key = "30d", Label = "30 Days" },
                new WidgetTheme.StandardTimeframeComboItem { Key = "All", Label = "All History" },
                new WidgetTheme.StandardTimeframeComboItem { Key = "Custom", Label = "Custom Range..." }
            };
            for (int i = 0; i < logPresets.Length; i++) _logTimeframeCombo.Items.Add(logPresets[i]);
            _logTimeframeCombo.SelectedIndex = 3; // 12 Hours (Default)

            TextChangedEventHandler onLogDateEdited = delegate
            {
                if (_suppressLogTimeframeSync || _logTimeframeCombo == null) return;
                _suppressLogTimeframeSync = true;
                try { _logTimeframeCombo.SelectedIndex = logPresets.Length - 1; }
                finally { _suppressLogTimeframeSync = false; }
            };
            _logFromBox.TextChanged += onLogDateEdited;
            _logToBox.TextChanged += onLogDateEdited;

            _logTimeframeCombo.SelectionChanged += delegate
            {
                if (_suppressLogTimeframeSync) return;
                WidgetTheme.StandardTimeframeComboItem sel = _logTimeframeCombo.SelectedItem as WidgetTheme.StandardTimeframeComboItem;
                if (sel == null || string.IsNullOrEmpty(sel.Key)) return;
                ApplyLoggingTimeframePreset(sel.Key, true);
            };
            tfHost.Children.Add(_logTimeframeCombo);
            Grid.SetColumn(tfHost, 1);
            fRow2.Children.Add(tfHost);

            StackPanel scanControls = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            _logVerdictCycleBtn = WidgetTheme.MakeTacticalButton("Verdict: ALL", WidgetTheme.BrushCyan, WidgetTheme.BrushInputBg, WidgetTheme.BrushBorder, new Thickness(8, 3, 8, 3));
            _logVerdictCycleBtn.Margin = new Thickness(6, 0, 5, 0);
            _logVerdictCycleBtn.Click += delegate
            {
                _logVerdictIdx = (_logVerdictIdx + 1) % LogVerdicts.Length;
                RebuildSelectorLabel(_logVerdictCycleBtn, FormatLogVerdictButtonLabel(LogVerdicts[_logVerdictIdx]));
                ExecuteLogScan();
            };

            _logDirCycleBtn = WidgetTheme.MakeTacticalButton("Dir: ALL", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushInputBg, WidgetTheme.BrushBorder, new Thickness(8, 3, 8, 3));
            _logDirCycleBtn.Margin = new Thickness(0, 0, 5, 0);
            _logDirCycleBtn.Click += delegate
            {
                _logDirIdx = (_logDirIdx + 1) % LogDirections.Length;
                RebuildSelectorLabel(_logDirCycleBtn, "Dir: " + LogDirections[_logDirIdx]);
                ExecuteLogScan();
            };

            Button scanBtn = WidgetTheme.MakeTacticalButton("Scan Logs", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(12, 3, 12, 3));
            scanBtn.Margin = new Thickness(0, 0, 5, 0);
            scanBtn.Click += delegate { ExecuteLogScan(); };

            Button resetBtn = WidgetTheme.MakeTacticalButton("Reset", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(9, 3, 9, 3));
            resetBtn.Click += delegate
            {
                _logServiceCombo.Text = "All Services";
                _logDstBox.Text = "";
                _logDomainBox.Text = "";
                _logProcessBox.Text = "";
                _logVerdictIdx = 0;
                _logDirIdx = 0;
                RebuildSelectorLabel(_logVerdictCycleBtn, "Verdict: ALL");
                RebuildSelectorLabel(_logDirCycleBtn, "Dir: ALL");
                ApplyLoggingTimeframePreset("12h", true);
            };

            scanControls.Children.Add(_logVerdictCycleBtn);
            scanControls.Children.Add(_logDirCycleBtn);
            scanControls.Children.Add(scanBtn);
            resetBtn.Margin = new Thickness(0, 0, 6, 0);
            scanControls.Children.Add(resetBtn);
            scanControls.Children.Add(WidgetTheme.MakeEditColumnsButton(delegate { return _loggingGrid; }, SetFooterNotice, new Thickness(8, 3.5, 8, 3.5)));
            Grid.SetColumn(scanControls, 2);
            fRow2.Children.Add(scanControls);

            filterStack.Children.Add(fRow2);
            _logFilterExpandedCard.Child = filterStack;
            filterHost.Children.Add(_logFilterExpandedCard);

            Grid.SetRow(filterHost, 0);
            panel.Children.Add(filterHost);

            // Row 1: Locked Centered Firewall & Row-Selection Action Strip above Logging Results Table
            Button btnLogBlock = WidgetTheme.MakeTacticalButton(
                "⛔ Block",
                WidgetTheme.BrushCrimsonBright,
                WidgetTheme.BrushCrimsonDim,
                WidgetTheme.BrushCrimson,
                new Thickness(10, 2.5, 10, 2.5));
            btnLogBlock.ToolTip = "Block checked (or selected) logged endpoint(s) immediately in Kernel WFP & Windows Firewall";
            btnLogBlock.Click += delegate { ExecuteCentralizedTableFirewallToggle(_loggingGrid, true, ClearAllLoggingRows); };

            Button btnLogAllow = WidgetTheme.MakeTacticalButton(
                "✓ Allow",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(10, 2.5, 10, 2.5));
            btnLogAllow.ToolTip = "Allow checked (or selected) logged endpoint(s) in WinSecurePC Firewall";
            btnLogAllow.Click += delegate { ExecuteCentralizedTableFirewallToggle(_loggingGrid, false, ClearAllLoggingRows); };

            Button btnLogIgnore = WidgetTheme.MakeTacticalButton(
                "🔇 Ignore",
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.BrushInputBg,
                WidgetTheme.BrushBorderBright,
                new Thickness(10, 2.5, 10, 2.5));
            btnLogIgnore.ToolTip = "Mute UI clutter & unread counters for checked (or selected) logged target(s) while keeping 100% of Kernel WFP enforcement & disk audit logging active";
            btnLogIgnore.Click += delegate { ExecuteCentralizedTableIgnoreNoise(_loggingGrid, ClearAllLoggingRows); };

            _loggingTopActionStrip = WidgetTheme.BuildLockedCenteredTableActionStrip(
                CheckAllLoggingRows,
                ClearAllLoggingRows,
                out _loggingCheckedCountBadge,
                btnLogBlock,
                btnLogAllow,
                btnLogIgnore);
            Grid.SetRow(_loggingTopActionStrip, 1);
            panel.Children.Add(_loggingTopActionStrip);

            // Row 2: Logging Results DataGrid
            _loggingGrid = new DataGrid();
            RegisterSortableAutoGrid(_loggingGrid);
            _loggingGrid.Columns.Add(WidgetTheme.BuildRowSelectionCheckBoxColumn(delegate(object rowObj, bool isChecked)
            {
                ConnectionRecord cr = rowObj as ConnectionRecord;
                if (cr != null)
                {
                    cr.IsRowChecked = isChecked;
                    string rk = GetLoggingRowStableKey(cr);
                    if (!string.IsNullOrEmpty(rk))
                    {
                        if (isChecked) _checkedLoggingKeys.Add(rk);
                        else _checkedLoggingKeys.Remove(rk);
                    }
                    UpdateTableCheckedCountBadge(_loggingGrid.Items, _loggingCheckedCountBadge);
                }
            }));
            DataGridTextColumn logDtCol = WidgetTheme.MakeAutoCol("Date & Time", "DisplayDateTime", true, 148, 215);
            logDtCol.SortMemberPath = "DateTimeLocal";
            _loggingGrid.Columns.Add(logDtCol);
            _loggingGrid.Columns.Add(WidgetTheme.MakeAutoCol("Dir", "Direction", true, 44, 75));
            _loggingGrid.Columns.Add(WidgetTheme.MakeAutoCol("Service", "ServiceLabel", true, 92, 165));
            _loggingGrid.Columns.Add(WidgetTheme.MakeAutoCol("Process", "ProcessDisplay", false, 95, 220));
            _loggingGrid.Columns.Add(WidgetTheme.MakeAutoCol("PID", "ProcessId", true, 48, 80));
            _loggingGrid.Columns.Add(WidgetTheme.BuildEndpointWithWhoisColumn("SRC", "SourceEndpoint", "SourceEndpoint", "CanWhoisSource", 122, 220, delegate(object r) { HandleInlineWhoisClicked(r, true); }));
            _loggingGrid.Columns.Add(WidgetTheme.BuildEndpointWithWhoisColumn("DST", "DestinationEndpoint", "DestinationEndpoint", "CanWhoisDestination", 136, 250, delegate(object r) { HandleInlineWhoisClicked(r, false); }));
            _loggingGrid.Columns.Add(BuildDomainWithCertColumn(OpenCertificateInspector));
            _loggingGrid.Columns.Add(BuildCertStatusColumn("TlsCertDetail"));
            _loggingGrid.Columns.Add(WidgetTheme.MakeCountryFlagColumn("Country", "CountryCode", null, "CountryName", 118, 185));
            _loggingGrid.Columns.Add(WidgetTheme.MakeInfraCol("Registration (WHOIS)", "DomainRegistrationSummary", "DomainInfraTooltip", 118, 168));
            _loggingGrid.Columns.Add(WidgetTheme.MakeInfraCol("Auth DNS (NS)", "AuthoritativeDnsSummary", "DomainInfraTooltip", 122, 178));
            _loggingGrid.Columns.Add(WidgetTheme.MakeInfraCol("Web Hosting & CDN", "WebHostingSummary", "DomainInfraTooltip", 135, 198));
            _loggingGrid.Columns.Add(BuildProfileColumn());
            _loggingGrid.Columns.Add(WidgetTheme.MakeAutoCol("Reason / Org", "Reason", false, 120, 300));
            _loggingGrid.Columns.Add(BuildVerdictStatusTextColumn("Verdict"));
            WidgetTheme.RegisterTableColumnManager(_loggingGrid, "main.logging");
            _loggingGrid.MouseDoubleClick += delegate(object sender, MouseButtonEventArgs e)
            {
                if (ForensicContextMenuBuilder.IsInteractiveButtonOrColumnHeader(e.OriginalSource as DependencyObject)) return;
                ConnectionRecord sel = _loggingGrid.SelectedItem as ConnectionRecord;
                if (sel != null)
                {
                    if (IsLicenseTierAllowedInUi(2))
                    {
                        InvestigateProcessAndOpenForensics(sel.ProcessId, sel.ProcessDisplay, sel.ProcessPath);
                    }
                    else
                    {
                        RunOpenSslCertificateCheck(sel.Domain, sel.RemoteIp, sel.RemotePort, sel.ProcessDisplay, this);
                    }
                }
            };
            AttachLoggingGridContextMenu(_loggingGrid);

            Grid.SetRow(_loggingGrid, 2);
            panel.Children.Add(_loggingGrid);

            // Row 2: Logging Summary + Analyze Process + Export CSV + Admin-Protected Clear Logs
            Grid bottomRow = new Grid { Margin = new Thickness(0, 6, 0, 0) };
            bottomRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            bottomRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _loggingSummaryText = WidgetTheme.MakeSingleLineText("Ready — click Scan Logs or choose a History window.", 11.2, FontWeights.Normal, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            Grid.SetColumn(_loggingSummaryText, 0);
            bottomRow.Children.Add(_loggingSummaryText);

            StackPanel logBtns = new StackPanel { Orientation = Orientation.Horizontal };
            Button analyzeLogBtn = WidgetTheme.MakeTacticalButton("Analyze Process", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 3, 10, 3));
            _loggingAnalyzeBtn = analyzeLogBtn;
            analyzeLogBtn.Margin = new Thickness(0, 0, 6, 0);
            analyzeLogBtn.Click += delegate
            {
                List<object> targets = CollectCheckedOrSelectedGridRows(_loggingGrid);
                ConnectionRecord sel = targets.Count > 0 ? (targets[0] as ConnectionRecord) : null;
                if (sel == null && _loggingGrid.Items.Count > 0) sel = _loggingGrid.Items[0] as ConnectionRecord;
                if (sel != null) InvestigateProcessAndOpenForensics(sel.ProcessId, sel.ProcessDisplay, sel.ProcessPath);
            };
            logBtns.Children.Add(analyzeLogBtn);

            Button ignoreLogBtn = WidgetTheme.MakeTacticalButton("Ignore Selected", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 4, 10, 4));
            ignoreLogBtn.Margin = new Thickness(0, 0, 6, 0);
            ignoreLogBtn.ToolTip = "Mute checked (or selected) repetitive process/domain/IP from UI & Non-FVEY Logged counter while keeping 100% of WFP enforcement & disk audit logs active";
            ignoreLogBtn.Click += delegate
            {
                ExecuteCentralizedTableIgnoreNoise(_loggingGrid, ClearAllLoggingRows);
            };
            logBtns.Children.Add(ignoreLogBtn);

            Button refreshLogsBtn = WidgetTheme.MakeTacticalButton("Refresh Logs", WidgetTheme.BrushCyan, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 4, 10, 4));
            refreshLogsBtn.Margin = new Thickness(0, 0, 6, 0);
            refreshLogsBtn.Click += delegate { ExecuteLogScan(); };

            Button exportFilteredBtn = WidgetTheme.MakeTacticalButton("Export Filtered CSV", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 4, 10, 4));
            exportFilteredBtn.Margin = new Thickness(0, 0, 6, 0);
            exportFilteredBtn.Click += OnExportFilteredLogsClicked;

            Button clearLogsBtn = WidgetTheme.MakeTacticalButton("Clear Logs (Admin)", WidgetTheme.BrushCrimson, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 4, 10, 4));
            clearLogsBtn.Click += delegate
            {
                SendMutatingCommandWithAdminPrompt(
                    "Clear recorded connection and blocked event log files",
                    new IpcRequest { Command = "CLEAR_LOGS" },
                    delegate(IpcResponse r)
                    {
                        if (r != null && r.Snapshot != null) _lastSnapshot = r.Snapshot;
                        ApplySnapshotToUi();
                        ExecuteLogScan();
                        if (r != null && !string.IsNullOrEmpty(r.Message)) SetFooterNotice(r.Message);
                    },
                    null);
            };

            logBtns.Children.Add(refreshLogsBtn);
            logBtns.Children.Add(exportFilteredBtn);
            logBtns.Children.Add(clearLogsBtn);
            Grid.SetColumn(logBtns, 1);
            bottomRow.Children.Add(logBtns);

            Grid.SetRow(bottomRow, 3);
            panel.Children.Add(bottomRow);

            SyncLogFilterPinState();
            return panel;
        }

        private void SyncLogFilterPinState()
        {
            if (_logFilterExpandedCard == null || _logFilterCollapsedBar == null) return;
            bool showOpen = _isLogFilterPinned || _isLogFilterExpanded;
            _logFilterExpandedCard.Visibility = showOpen ? Visibility.Visible : Visibility.Collapsed;
            _logFilterCollapsedBar.Visibility = showOpen ? Visibility.Collapsed : Visibility.Visible;

            if (_logPinBtn != null)
            {
                _logPinBtn.Foreground = _isLogFilterPinned ? WidgetTheme.BrushEmerald : WidgetTheme.BrushTextSecondary;
                _logPinBtn.Background = _isLogFilterPinned ? WidgetTheme.BrushEmeraldDim : WidgetTheme.BrushCardAltBg;
                _logPinBtn.BorderBrush = _isLogFilterPinned ? WidgetTheme.BrushEmerald : WidgetTheme.BrushBorder;
                RebuildSelectorLabel(_logPinBtn, _isLogFilterPinned ? "📌 Pinned" : "📌 Pin Bar");
            }
            if (_logHideBtn != null)
            {
                _logHideBtn.Visibility = (!_isLogFilterPinned && _isLogFilterExpanded) ? Visibility.Visible : Visibility.Collapsed;
            }
        }

        private static void AddInlineLabel(Grid g, int col, string text)
        {
            TextBlock tb = WidgetTheme.MakeSingleLineText(text, 11.0, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            tb.Margin = new Thickness(col == 0 ? 0 : 7, 0, 4, 0);
            Grid.SetColumn(tb, col);
            g.Children.Add(tb);
        }

        private TextBox MakeLogInputBox(string initial, string tooltip)
        {
            TextBox tb = new TextBox
            {
                Text = initial,
                ToolTip = tooltip,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(6, 3, 6, 3),
                MinHeight = 26,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.2,
                VerticalContentAlignment = VerticalAlignment.Center
            };
            WidgetTheme.HardenTextInput(tb, InputSecurityGuard.MaxFilterQueryLength);
            tb.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Enter)
                {
                    e.Handled = true;
                    ExecuteLogScan();
                }
            };
            return tb;
        }

        private static ComboBox MakeDarkEditableCombo(string[] items, string tooltip)
        {
            ComboBox cb = WidgetTheme.MakeDarkComboBox(true, tooltip);
            for (int i = 0; i < items.Length; i++)
            {
                cb.Items.Add(items[i]);
            }
            cb.SelectedIndex = 0;
            return cb;
        }

        private static Button MakeHistoryPresetBtn(string label, Action onClick)
        {
            Button b = WidgetTheme.MakeTacticalButton(label, WidgetTheme.BrushTextSecondary, WidgetTheme.BrushInputBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            b.MinHeight = 22;
            b.Margin = new Thickness(0, 1, 4, 1);
            b.Click += delegate { onClick(); };
            return b;
        }

        private void ApplyLoggingTimeframePreset(string key, bool triggerScan)
        {
            if (string.Equals(key, "Custom", StringComparison.OrdinalIgnoreCase)) return;
            _suppressLogTimeframeSync = true;
            try
            {
                if (_logTimeframeCombo != null)
                {
                    for (int i = 0; i < _logTimeframeCombo.Items.Count; i++)
                    {
                        WidgetTheme.StandardTimeframeComboItem it = _logTimeframeCombo.Items[i] as WidgetTheme.StandardTimeframeComboItem;
                        if (it != null && string.Equals(it.Key, key, StringComparison.OrdinalIgnoreCase))
                        {
                            _logTimeframeCombo.SelectedIndex = i;
                            break;
                        }
                    }
                }

                UserDisplaySettings disp = UserDisplaySettings.Current;
                DateTime nowUtc = DateTime.UtcNow;
                if (string.Equals(key, "All", StringComparison.OrdinalIgnoreCase))
                {
                    _logFromBox.Text = "";
                    _logToBox.Text = "";
                }
                else if (string.Equals(key, "1h", StringComparison.OrdinalIgnoreCase))
                {
                    _logFromBox.Text = disp.FormatDateTime(nowUtc.AddHours(-1));
                    _logToBox.Text = disp.FormatDateTime(nowUtc);
                }
                else if (string.Equals(key, "3h", StringComparison.OrdinalIgnoreCase))
                {
                    _logFromBox.Text = disp.FormatDateTime(nowUtc.AddHours(-3));
                    _logToBox.Text = disp.FormatDateTime(nowUtc);
                }
                else if (string.Equals(key, "6h", StringComparison.OrdinalIgnoreCase))
                {
                    _logFromBox.Text = disp.FormatDateTime(nowUtc.AddHours(-6));
                    _logToBox.Text = disp.FormatDateTime(nowUtc);
                }
                else if (string.Equals(key, "12h", StringComparison.OrdinalIgnoreCase))
                {
                    _logFromBox.Text = disp.FormatDateTime(nowUtc.AddHours(-12));
                    _logToBox.Text = disp.FormatDateTime(nowUtc);
                }
                else if (string.Equals(key, "24h", StringComparison.OrdinalIgnoreCase))
                {
                    _logFromBox.Text = disp.FormatDateTime(nowUtc.AddHours(-24));
                    _logToBox.Text = disp.FormatDateTime(nowUtc);
                }
                else if (string.Equals(key, "48h", StringComparison.OrdinalIgnoreCase))
                {
                    _logFromBox.Text = disp.FormatDateTime(nowUtc.AddHours(-48));
                    _logToBox.Text = disp.FormatDateTime(nowUtc);
                }
                else if (string.Equals(key, "72h", StringComparison.OrdinalIgnoreCase))
                {
                    _logFromBox.Text = disp.FormatDateTime(nowUtc.AddHours(-72));
                    _logToBox.Text = disp.FormatDateTime(nowUtc);
                }
                else if (string.Equals(key, "Today", StringComparison.OrdinalIgnoreCase))
                {
                    DateTime d = disp.ConvertUtcToDisplayZone(nowUtc).Date;
                    string fmt = string.IsNullOrEmpty(disp.DateFormatPattern) ? UserDisplaySettings.DefaultDateFormatPattern : disp.DateFormatPattern;
                    _logFromBox.Text = d.ToString(fmt, CultureInfo.InvariantCulture) + " 00:00:00";
                    _logToBox.Text = d.ToString(fmt, CultureInfo.InvariantCulture) + " 23:59:59";
                }
                else if (string.Equals(key, "Yesterday", StringComparison.OrdinalIgnoreCase))
                {
                    DateTime y = disp.ConvertUtcToDisplayZone(nowUtc).Date.AddDays(-1);
                    string fmt = string.IsNullOrEmpty(disp.DateFormatPattern) ? UserDisplaySettings.DefaultDateFormatPattern : disp.DateFormatPattern;
                    _logFromBox.Text = y.ToString(fmt, CultureInfo.InvariantCulture) + " 00:00:00";
                    _logToBox.Text = y.ToString(fmt, CultureInfo.InvariantCulture) + " 23:59:59";
                }
                else if (string.Equals(key, "3d", StringComparison.OrdinalIgnoreCase))
                {
                    _logFromBox.Text = disp.FormatDateTime(nowUtc.AddDays(-3));
                    _logToBox.Text = disp.FormatDateTime(nowUtc);
                }
                else if (string.Equals(key, "7d", StringComparison.OrdinalIgnoreCase))
                {
                    _logFromBox.Text = disp.FormatDateTime(nowUtc.AddDays(-7));
                    _logToBox.Text = disp.FormatDateTime(nowUtc);
                }
                else if (string.Equals(key, "30d", StringComparison.OrdinalIgnoreCase))
                {
                    _logFromBox.Text = disp.FormatDateTime(nowUtc.AddDays(-30));
                    _logToBox.Text = disp.FormatDateTime(nowUtc);
                }
            }
            finally
            {
                _suppressLogTimeframeSync = false;
            }
            if (triggerScan) ExecuteLogScan();
        }

        private void ApplyRelativeHistoryHours(int hours)
        {
            ApplyLoggingTimeframePreset(hours + "h", true);
        }

        private void ApplyRelativeHistoryDays(int days)
        {
            ApplyLoggingTimeframePreset(days + "d", true);
        }

        public void ExecuteLogScan()
        {
            if (_loggingShowcaseLocked || _loggingGrid == null) return;

            DateTime? startLocal = null;
            DateTime? endLocal = null;
            string fromRaw = (_logFromBox.Text ?? "").Trim();
            string toRaw = (_logToBox.Text ?? "").Trim();

            DateTime parsedFromUtc;
            if (!string.IsNullOrEmpty(fromRaw))
            {
                if (!UserDisplaySettings.Current.TryParseQueryBoundaryUtc(fromRaw, false, out parsedFromUtc))
                {
                    _loggingSummaryText.Text = "Invalid From Date/Time (use " + UserDisplaySettings.Current.DateFormatPattern + " HH:mm[:ss]).";
                    return;
                }
                startLocal = parsedFromUtc.ToLocalTime();
            }
            DateTime parsedToUtc;
            if (!string.IsNullOrEmpty(toRaw))
            {
                if (!UserDisplaySettings.Current.TryParseQueryBoundaryUtc(toRaw, true, out parsedToUtc))
                {
                    _loggingSummaryText.Text = "Invalid To Date/Time (use " + UserDisplaySettings.Current.DateFormatPattern + " HH:mm[:ss]).";
                    return;
                }
                endLocal = parsedToUtc.ToLocalTime();
            }

            string svc = (_logServiceCombo.Text ?? "").Trim();
            string dst = (_logDstBox.Text ?? "").Trim();
            string dom = (_logDomainBox.Text ?? "").Trim();
            string proc = (_logProcessBox.Text ?? "").Trim();
            string verdict = LogVerdicts[_logVerdictIdx];
            string dir = LogDirections[_logDirIdx];

            string startIso = startLocal.HasValue ? startLocal.Value.ToString("yyyy-MM-dd HH:mm:ss") : "";
            string endIso = endLocal.HasValue ? endLocal.Value.ToString("yyyy-MM-dd HH:mm:ss") : "";

            SendBackendCommandAsync(new IpcRequest
            {
                Command = "SEARCH_HISTORY",
                Key = proc,
                Value = verdict,
                ServiceFilter = svc,
                DstFilter = dst,
                DomainFilter = dom,
                DirFilter = dir,
                StartIso = startIso,
                EndIso = endIso,
                Minutes = 1500
            }, delegate(IpcResponse r)
            {
                if (_loggingShowcaseLocked) return;
                if (r != null && r.Ok && r.SearchResults != null)
                {
                    SetLoggingShowcaseRows(r.SearchResults, startLocal, endLocal, false);
                }
            });
        }

        public void SetLoggingShowcaseRows(List<ConnectionRecord> rows, DateTime? startLocal, DateTime? endLocal, bool lockShowcase)
        {
            _loggingShowcaseLocked = lockShowcase;
            _currentLogResults = rows ?? new List<ConnectionRecord>();

            string q = (_searchBox != null ? _searchBox.Text : "") ?? "";
            q = q.Trim();
            string activeVerdictFilter = LogVerdicts[_logVerdictIdx];
            List<ConnectionRecord> toBind = new List<ConnectionRecord>(_currentLogResults.Count);
            for (int i = 0; i < _currentLogResults.Count; i++)
            {
                ConnectionRecord c = _currentLogResults[i];
                if (c == null) continue;
                CountryCatalog.ReconcileTrustedDomainVerdict(c);
                if (!string.Equals(activeVerdictFilter, "ALL", StringComparison.OrdinalIgnoreCase))
                {
                    if (string.Equals(activeVerdictFilter, "MONITOR", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!CountryCatalog.IsMediumThreatNonFveyFlow(c.CountryCode, c.Domain, c.Verdict))
                            continue;
                    }
                    else if (!string.Equals(c.Verdict, activeVerdictFilter, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                }
                if (!string.IsNullOrEmpty(q) &&
                    !MatchesQuery(q, c.DateTimeLocal, c.ServiceLabel, c.ProcessDisplay, c.SourceEndpoint, c.DestinationEndpoint, c.Domain, c.CountryCode, c.Reason, c.Verdict))
                {
                    continue;
                }
                c.IsRowChecked = _checkedLoggingKeys.Contains(GetLoggingRowStableKey(c));
                toBind.Add(c);
            }

            BindGridPreservingSort(_loggingGrid, toBind);
            UpdateTableCheckedCountBadge(toBind, _loggingCheckedCountBadge);

            string winText = (startLocal.HasValue || endLocal.HasValue)
                ? string.Format("{0} .. {1}",
                    startLocal.HasValue ? startLocal.Value.ToString("yyyy-MM-dd HH:mm") : "Start",
                    endLocal.HasValue ? endLocal.Value.ToString("yyyy-MM-dd HH:mm") : "Now")
                : "All Recorded History";
            _loggingSummaryText.Text = string.Format("Matched {0} log record(s)  |  Window: {1}", toBind.Count, winText);

            if (!_isLogFilterPinned && _isLogFilterExpanded && !lockShowcase)
            {
                // Auto-hide unpinned drop-down after explicit scan if desired? Keep open while interacting until user clicks ▲ Hide or switches.
            }
        }

        private void OnExportFilteredLogsClicked(object sender, RoutedEventArgs e)
        {
            if (_currentLogResults == null || _currentLogResults.Count == 0)
            {
                SetFooterNotice("No filtered log records to export.");
                return;
            }
            string logsDir = System.IO.Path.Combine(_baseDir, "logs");
            string saved;
            using (EventLogStore exporter = new EventLogStore(logsDir))
            {
                saved = exporter.ExportSnapshotCsv(_currentLogResults, null, null);
            }
            SetFooterNotice("Exported filtered log CSV -> " + saved);
        }

        // --- TAB 3: REGION & FVEY POLICY (Default Checkboxes + Custom Orange Checkboxes + Add / Remove Custom) ---
        private Grid BuildRegionPolicyPanel()
        {
            Grid panel = new Grid();
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 0: Organized Default + Custom Orange Policy Card
            panel.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // 1: Country Matrix Grid
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 2: Bottom Action Bar

            Border topCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 9, 12, 9),
                Margin = new Thickness(0, 0, 0, 8)
            };

            StackPanel policySections = new StackPanel();

            // Section 1: Built-in Default Regional, TLD & Ad-Domain Checkboxes (Cannot be deleted; uncheck to disable)
            TextBlock builtInHdr = WidgetTheme.MakeSingleLineText(
                "DEFAULT REGIONAL, TLD & AD-DOMAIN BLOCK POLICIES  (BUILT-IN — UNCHECK TO DISABLE BLOCK)",
                10.8, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            builtInHdr.Margin = new Thickness(0, 0, 0, 5);
            policySections.Children.Add(builtInHdr);

            WrapPanel togglesWrap = new WrapPanel { Orientation = Orientation.Horizontal };
            _chkChina = MakeDefaultPolicyCheckBox("Block China + HK / MO", "CN");
            _chkRussia = MakeDefaultPolicyCheckBox("Block Russia + BY", "RU");
            _chkIran = MakeDefaultPolicyCheckBox("Block Iran", "IR");
            _chkMiddleEast = MakeDefaultPolicyCheckBox("Block Middle East", "ME");
            _chkApac = MakeDefaultPolicyCheckBox("Block Non-FVEY APAC", "APAC");
            _chkDomains = MakeDefaultPolicyCheckBox("Block .cn / .ru / .ir / .kp / .by / .sy TLDs", "DNS");
            _chkAdDomains = MakeDefaultPolicyCheckBox("Block Ad & Tracker Domains (doubleclick.net + Ad Networks)", "ADS");
            _chkAdDomains.ToolTip = "Enabled by default. Automatically blocks doubleclick.net, googlesyndication.com, googleadservices.com, criteo.com, adnxs.com, rubiconproject.com, taboola.com, outbrain.com, adsrvr.org, amazon-adsystem.com, and 90+ RTB/ad-exchange networks (uncheck anytime to disable, or whitelist individual domains in Allowlist).";

            togglesWrap.Children.Add(_chkChina);
            togglesWrap.Children.Add(_chkRussia);
            togglesWrap.Children.Add(_chkIran);
            togglesWrap.Children.Add(_chkMiddleEast);
            togglesWrap.Children.Add(_chkApac);
            togglesWrap.Children.Add(_chkDomains);
            togglesWrap.Children.Add(_chkAdDomains);
            policySections.Children.Add(togglesWrap);

            // Divider
            Border sep = new Border
            {
                Height = 1,
                Background = WidgetTheme.BrushBorder,
                Margin = new Thickness(0, 8, 0, 8)
            };
            policySections.Children.Add(sep);

            // Section 2: Operator-Added Custom Regions & Block Policies (Gentle Orange Checkboxes + Removable)
            TextBlock customHdr = WidgetTheme.MakeSingleLineText(
                "CUSTOM ADDED REGIONS & BLOCK POLICIES  (OPERATOR-ADDED — ORANGE CHECKBOX TO ENABLE/DISABLE, × TO REMOVE)",
                10.8, FontWeights.Bold, WidgetTheme.BrushGentleOrange, WidgetTheme.FontMono);
            customHdr.Margin = new Thickness(0, 0, 0, 5);
            policySections.Children.Add(customHdr);

            _customRegionsWrap = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 6) };
            _customRegionsEmptyHint = WidgetTheme.MakeSingleLineText(
                "No additional countries/territories or custom block policies added yet.",
                11.2, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            _customRegionsWrap.Children.Add(_customRegionsEmptyHint);
            policySections.Children.Add(_customRegionsWrap);

            // Add Country / Territory / Block Policy bar
            Grid addRegionBar = new Grid { Margin = new Thickness(0, 2, 0, 0) };
            addRegionBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            addRegionBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(215) });
            addRegionBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            addRegionBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(110) });
            addRegionBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            addRegionBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            addRegionBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            AddInlineLabel(addRegionBar, 0, "Select Country/Territory:");
            _addRegionCombo = WidgetTheme.MakeDarkComboBox(false, "Select a country or territory to add");
            PopulateAddableCountryCombo();
            _addRegionCombo.SelectionChanged += delegate
            {
                CountryOptionItem opt = _addRegionCombo.SelectedItem as CountryOptionItem;
                if (opt != null && !string.IsNullOrEmpty(opt.Code))
                {
                    _addRegionCodeBox.Text = opt.Code;
                }
            };
            Grid.SetColumn(_addRegionCombo, 1);
            addRegionBar.Children.Add(_addRegionCombo);

            AddInlineLabel(addRegionBar, 2, "ISO or .TLD:");
            _addRegionCodeBox = new TextBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushGentleOrange,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(6, 3, 6, 3),
                MinHeight = 26,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.5,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = "2-letter ISO code (e.g. DE, BR, VE, CU, ZA) or domain/TLD policy (e.g. .xyz, .top)"
            };
            WidgetTheme.HardenTextInput(_addRegionCodeBox, 128);
            Grid.SetColumn(_addRegionCodeBox, 3);
            addRegionBar.Children.Add(_addRegionCodeBox);

            AddInlineLabel(addRegionBar, 4, "Label (Optional):");
            _addRegionLabelBox = new TextBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushGentleOrange,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(6, 3, 6, 3),
                Margin = new Thickness(0, 0, 8, 0),
                MinHeight = 26,
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.5,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = "Optional custom display label"
            };
            WidgetTheme.HardenTextInput(_addRegionLabelBox, 80);
            Grid.SetColumn(_addRegionLabelBox, 5);
            addRegionBar.Children.Add(_addRegionLabelBox);

            Button addRegionBtn = WidgetTheme.MakeTacticalButton("+ Add Region / Policy", WidgetTheme.BrushGentleOrange, WidgetTheme.BrushGentleOrangeDim, WidgetTheme.BrushGentleOrange, new Thickness(12, 4, 12, 4));
            addRegionBtn.Click += OnAddCustomRegionClicked;
            Grid.SetColumn(addRegionBtn, 6);
            addRegionBar.Children.Add(addRegionBtn);

            policySections.Children.Add(addRegionBar);
            topCard.Child = policySections;
            Grid.SetRow(topCard, 0);
            panel.Children.Add(topCard);

            // Country / Territory Matrix DataGrid
            _countryGrid = new DataGrid();
            RegisterSortableAutoGrid(_countryGrid);
            _countryGrid.Columns.Add(WidgetTheme.MakeAutoCol("ISO", "Code", true, 54, 90));
            _countryGrid.Columns.Add(WidgetTheme.MakeCountryFlagColumn("Country / Territory", "Code", "Name", "Name", 175, 340));
            _countryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Regional Group", "GroupLabel", false, 130, 260));
            _countryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Policy Origin", "DefaultPolicyLabel", false, 150, 300));
            _countryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Effective Verdict", "ActiveStatusLabel", true, 135, 220));
            WidgetTheme.RegisterTableColumnManager(_countryGrid, "main.policies_country");
            AttachCountryPolicyGridContextMenu(_countryGrid);

            Grid.SetRow(_countryGrid, 1);
            panel.Children.Add(_countryGrid);

            StackPanel bottomBar = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 7, 0, 0) };
            Button toggleCountryBtn = WidgetTheme.MakeTacticalButton("Toggle Selected Country (Block / Track)", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(12, 4, 12, 4));
            toggleCountryBtn.Margin = new Thickness(0, 0, 8, 0);
            toggleCountryBtn.Click += OnToggleSelectedCountryClicked;

            Button removeCustomCountryBtn = WidgetTheme.MakeTacticalButton("Remove Selected Custom Region", WidgetTheme.BrushGentleOrange, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(12, 4, 12, 4));
            removeCustomCountryBtn.Margin = new Thickness(0, 0, 8, 0);
            removeCustomCountryBtn.Click += OnRemoveSelectedCountryClicked;

            Button resetPolicyBtn = WidgetTheme.MakeTacticalButton("Reset Built-In FVEY + US Territories Defaults", WidgetTheme.BrushEmerald, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(12, 4, 12, 4));
            resetPolicyBtn.Click += delegate
            {
                SendMutatingCommandWithAdminPrompt(
                    "Reset regional overrides to strict FVEY + US Territories defaults",
                    new IpcRequest { Command = "RESET_OVERRIDES" },
                    delegate(IpcResponse r)
                    {
                        if (r != null && r.Snapshot != null) _lastSnapshot = r.Snapshot;
                        ApplySnapshotToUi();
                        if (r != null && r.NeedsElevation)
                        {
                            RunElevatedFirewallHelperAsync("clear", null, null, null);
                        }
                        else
                        {
                            SetFooterNotice("Restored strict FVEY + US Territories policy defaults.");
                        }
                    },
                    null);
            };

            bottomBar.Children.Add(toggleCountryBtn);
            bottomBar.Children.Add(removeCustomCountryBtn);
            resetPolicyBtn.Margin = new Thickness(0, 0, 8, 0);
            bottomBar.Children.Add(resetPolicyBtn);
            bottomBar.Children.Add(WidgetTheme.MakeEditColumnsButton(delegate { return _countryGrid; }, SetFooterNotice, new Thickness(9, 4, 9, 4)));
            Grid.SetRow(bottomBar, 2);
            panel.Children.Add(bottomBar);

            return panel;
        }

        private void PopulateAddableCountryCombo()
        {
            _addRegionCombo.Items.Clear();
            _addRegionCombo.Items.Add(new CountryOptionItem { Code = "", Display = "— Choose Country / Territory or type ISO/.TLD —" });
            IList<CountryMeta> catalog = CountryCatalog.GetCatalog();
            for (int i = 0; i < catalog.Count; i++)
            {
                CountryMeta m = catalog[i];
                if (m.Code == "LAN" || m.DefaultBlocked) continue;
                _addRegionCombo.Items.Add(new CountryOptionItem
                {
                    Code = m.Code,
                    Display = string.Format("{0} — {1}", m.Code, m.Name)
                });
            }
            _addRegionCombo.SelectedIndex = 0;
        }

        private void RebuildCustomRegionCheckboxes(List<CustomRegionPolicy> customList)
        {
            if (_customRegionsWrap == null) return;
            _customRegionsWrap.Children.Clear();

            if (customList == null || customList.Count == 0)
            {
                _customRegionsWrap.Children.Add(_customRegionsEmptyHint);
                return;
            }

            for (int i = 0; i < customList.Count; i++)
            {
                CustomRegionPolicy item = customList[i];
                if (item == null) continue;
                string capturedId = item.Id;
                string capturedName = item.Name;

                Border pill = new Border
                {
                    Background = WidgetTheme.BrushInputBg,
                    BorderBrush = WidgetTheme.BrushGentleOrange,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(5),
                    Padding = new Thickness(8, 3, 6, 3),
                    Margin = new Thickness(0, 2, 8, 4)
                };

                StackPanel sp = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

                CheckBox orangeCb = WidgetTheme.MakeColoredCheckBox(
                    item.Name,
                    WidgetTheme.BrushGentleOrange,
                    WidgetTheme.BrushGentleOrangeDim,
                    WidgetTheme.BrushGentleOrangeSoft);
                orangeCb.Margin = new Thickness(0, 0, 6, 0);
                orangeCb.IsChecked = item.Enabled;

                orangeCb.Click += delegate(object s, RoutedEventArgs e)
                {
                    bool nextEnabled = orangeCb.IsChecked == true;
                    SendMutatingCommandWithAdminPrompt(
                        string.Format("{0} custom policy: {1}", nextEnabled ? "Enable" : "Disable", capturedName),
                        new IpcRequest
                        {
                            Command = "TOGGLE_CUSTOM_REGION",
                            Key = capturedId,
                            BoolFlag = nextEnabled
                        },
                        delegate(IpcResponse r)
                        {
                            if (r != null && r.Snapshot != null) _lastSnapshot = r.Snapshot;
                            ApplySnapshotToUi();
                            SetFooterNotice(string.Format("{0} -> {1}", capturedName, nextEnabled ? "BLOCKING" : "DISABLED"));
                        },
                        delegate
                        {
                            ApplySnapshotToUi();
                        });
                };

                Button delBtn = WidgetTheme.MakeTacticalButton("×", WidgetTheme.BrushCrimson, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(6, 0, 6, 0));
                delBtn.MinHeight = 20;
                delBtn.ToolTip = "Remove custom policy " + capturedName;
                delBtn.Click += delegate
                {
                    SendMutatingCommandWithAdminPrompt(
                        "Remove custom policy: " + capturedName,
                        new IpcRequest { Command = "REMOVE_CUSTOM_REGION", Key = capturedId },
                        delegate(IpcResponse r)
                        {
                            if (r != null && r.Snapshot != null) _lastSnapshot = r.Snapshot;
                            ApplySnapshotToUi();
                            SetFooterNotice("Removed custom policy: " + capturedName);
                        },
                        null);
                };

                sp.Children.Add(orangeCb);
                sp.Children.Add(delBtn);
                pill.Child = sp;
                _customRegionsWrap.Children.Add(pill);
            }
        }

        private void OnAddCustomRegionClicked(object sender, RoutedEventArgs e)
        {
            string code = (_addRegionCodeBox.Text ?? "").Trim();
            string label = (_addRegionLabelBox.Text ?? "").Trim();
            if (string.IsNullOrEmpty(code))
            {
                CountryOptionItem opt = _addRegionCombo.SelectedItem as CountryOptionItem;
                if (opt != null) code = opt.Code ?? "";
            }
            if (string.IsNullOrEmpty(code))
            {
                SetFooterNotice("Select a country/territory or enter an ISO code (e.g. DE, VE) or .tld (e.g. .xyz).");
                return;
            }

            string kind = code.StartsWith(".") || code.Length > 2 ? "Tld" : "Country";
            SendMutatingCommandWithAdminPrompt(
                "Add custom region / block policy (" + code + ")",
                new IpcRequest
                {
                    Command = "ADD_CUSTOM_REGION",
                    Key = code,
                    Value = label,
                    Extra = kind
                },
                delegate(IpcResponse r)
                {
                    if (r != null)
                    {
                        if (r.Snapshot != null) _lastSnapshot = r.Snapshot;
                        ApplySnapshotToUi();
                        if (r.Ok)
                        {
                            _addRegionCodeBox.Text = "";
                            _addRegionLabelBox.Text = "";
                            _addRegionCombo.SelectedIndex = 0;
                        }
                        if (!string.IsNullOrEmpty(r.Message)) SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void OnRemoveSelectedCountryClicked(object sender, RoutedEventArgs e)
        {
            CountryPolicyRow row = _countryGrid.SelectedItem as CountryPolicyRow;
            if (row == null)
            {
                SetFooterNotice("Select a custom-added country row first.");
                return;
            }
            if (!row.IsCustomAdded)
            {
                SetFooterNotice("Default built-in countries/territories cannot be deleted — uncheck its region checkbox or toggle to disable blocking.");
                return;
            }

            SendMutatingCommandWithAdminPrompt(
                "Remove custom-added country/territory (" + row.Code + ")",
                new IpcRequest { Command = "REMOVE_CUSTOM_REGION", Key = row.Code },
                delegate(IpcResponse r)
                {
                    if (r != null && r.Snapshot != null) _lastSnapshot = r.Snapshot;
                    ApplySnapshotToUi();
                    if (r != null && !string.IsNullOrEmpty(r.Message)) SetFooterNotice(r.Message);
                },
                null);
        }

        // --- TAB 4: ALLOWLIST & SYSTEM DIAGNOSTICS ---
        private Grid BuildAllowlistSystemPanel()
        {
            Grid panel = new Grid();
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            panel.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            Border sysCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 6, 12, 6),
                Margin = new Thickness(0, 0, 0, 7)
            };
            Grid sysGrid = new Grid();
            sysGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            sysGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _sysDiagSummary = WidgetTheme.MakeSingleLineText(
                "ALLOWLIST & CUSTOM RULES",
                11.5,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            _sysDiagSummary.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(_sysDiagSummary, 0);
            sysGrid.Children.Add(_sysDiagSummary);

            StackPanel sysBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Button exportCsvBtn = WidgetTheme.MakeTacticalButton("Export CSV Audit", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(11, 5, 11, 5));
            exportCsvBtn.Margin = new Thickness(8, 0, 6, 0);
            exportCsvBtn.Click += OnExportCsvClicked;

            Button openLogsBtn = WidgetTheme.MakeTacticalButton("Open Logs Folder", WidgetTheme.BrushCyan, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(11, 5, 11, 5));
            openLogsBtn.Click += delegate
            {
                string logsDir = System.IO.Path.Combine(_baseDir, "logs");
                WidgetTheme.OpenDirectoryInExplorerSafe(logsDir);
            };
            sysBtns.Children.Add(exportCsvBtn);
            openLogsBtn.Margin = new Thickness(0, 0, 6, 0);
            sysBtns.Children.Add(openLogsBtn);
            sysBtns.Children.Add(WidgetTheme.MakeEditColumnsButton(delegate { return _allowGrid; }, SetFooterNotice, new Thickness(9, 5, 9, 5)));
            Grid.SetColumn(sysBtns, 1);
            sysGrid.Children.Add(sysBtns);
            sysCard.Child = sysGrid;

            Grid.SetRow(sysCard, 0);
            panel.Children.Add(sysCard);

            _allowGrid = new DataGrid();
            RegisterSortableAutoGrid(_allowGrid);
            _allowGrid.Columns.Add(WidgetTheme.MakeAutoCol("ID", "Id", true, 74, 120));
            _allowGrid.Columns.Add(WidgetTheme.MakeAutoCol("Rule", "Kind", true, 116, 190));
            _allowGrid.Columns.Add(WidgetTheme.MakeAutoCol("Target IP / CIDR / Range / Domain / Process", "Value", true, 180, 420));
            _allowGrid.Columns.Add(WidgetTheme.MakeAutoCol("Scope / Expiration", "ExpiryLabel", false, 130, 220));
            _allowGrid.Columns.Add(WidgetTheme.MakeAutoCol("Note", "Note", false, 140, 380));
            WidgetTheme.RegisterTableColumnManager(_allowGrid, "main.allowlist");
            AttachAllowlistGridContextMenu(_allowGrid);
            Grid.SetRow(_allowGrid, 1);
            panel.Children.Add(_allowGrid);

            Grid addBar = new Grid { Margin = new Thickness(0, 7, 0, 0) };
            addBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(126) });
            addBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            addBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(136) });
            addBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            addBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _allowKindCycleBtn = WidgetTheme.MakeTacticalButton("Type: Ip", WidgetTheme.BrushCyan, WidgetTheme.BrushInputBg, WidgetTheme.BrushBorder, new Thickness(8, 4, 8, 4));
            _allowKindCycleBtn.Margin = new Thickness(0, 0, 6, 0);
            _allowKindCycleBtn.Click += delegate
            {
                _allowKindIdx = (_allowKindIdx + 1) % AllowKinds.Length;
                RebuildSelectorLabel(_allowKindCycleBtn, "Type: " + AllowKinds[_allowKindIdx]);
            };
            Grid.SetColumn(_allowKindCycleBtn, 0);
            addBar.Children.Add(_allowKindCycleBtn);

            _allowValueBox = new TextBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 4, 8, 4),
                Margin = new Thickness(0, 0, 6, 0),
                MinHeight = 28,
                FontFamily = WidgetTheme.FontMono,
                VerticalContentAlignment = VerticalAlignment.Center
            };
            WidgetTheme.HardenTextInput(_allowValueBox, InputSecurityGuard.MaxUiTargetLength);
            Grid.SetColumn(_allowValueBox, 1);
            addBar.Children.Add(_allowValueBox);

            _allowDurationCycleBtn = WidgetTheme.MakeTacticalButton("Scope: 15 Minutes", WidgetTheme.BrushAmber, WidgetTheme.BrushInputBg, WidgetTheme.BrushBorder, new Thickness(8, 4, 8, 4));
            _allowDurationCycleBtn.Margin = new Thickness(0, 0, 6, 0);
            _allowDurationCycleBtn.Click += delegate
            {
                _allowDurationIdx = (_allowDurationIdx + 1) % AllowDurations.Length;
                RebuildSelectorLabel(_allowDurationCycleBtn, "Scope: " + AllowDurations[_allowDurationIdx]);
            };
            Grid.SetColumn(_allowDurationCycleBtn, 2);
            addBar.Children.Add(_allowDurationCycleBtn);

            Button addAllowBtn = WidgetTheme.MakeTacticalButton("Add Exemption", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(12, 4, 12, 4));
            addAllowBtn.Margin = new Thickness(0, 0, 6, 0);
            addAllowBtn.Click += OnManualAddAllowClicked;
            Grid.SetColumn(addAllowBtn, 3);
            addBar.Children.Add(addAllowBtn);

            Button removeAllowBtn = WidgetTheme.MakeTacticalButton("Remove Selected", WidgetTheme.BrushCrimson, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(12, 4, 12, 4));
            removeAllowBtn.Click += OnRemoveAllowClicked;
            Grid.SetColumn(removeAllowBtn, 4);
            addBar.Children.Add(removeAllowBtn);

            Grid.SetRow(addBar, 2);
            panel.Children.Add(addBar);

            return panel;
        }

        // --- TAB 5: FORENSICS (Sub-Pages: Network Traffic Analysis, Local System Analysis, Data Tracker, Forensic Heatmaps) ---
        private Grid BuildForensicsPanel()
        {
            Grid host = new Grid();
            host.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            host.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Border subNavBorder = new Border
            {
                BorderThickness = new Thickness(1.6, 1.6, 1.6, 0),
                CornerRadius = new CornerRadius(6, 6, 0, 0),
                Padding = new Thickness(10, 5, 10, 0),
                Margin = new Thickness(0)
            };
            _forensicsSubNavBorder = subNavBorder;
            SurfaceThemePalette.ApplyTabBannerStrip(subNavBorder, "banner.sub_tabs");
            Grid subNavGrid = new Grid();
            subNavGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            subNavGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            StackPanel subTabStrip = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Bottom };
            _trafficSubTabBtns = new Button[4];

            Button flowGraphSubBtn = WidgetTheme.MakeCardDeckTabButton(
                "❖ Traffic Analysis",
                WidgetTheme.BrushCrimsonBright,
                Brushes.Transparent,
                Brushes.Transparent,
                new Thickness(9, 5, 9, 5));
            flowGraphSubBtn.FontSize = 11.8;
            flowGraphSubBtn.Click += delegate { SwitchTrafficAnalysisSubView(0, false); };
            _trafficSubTabBtns[0] = flowGraphSubBtn;
            subTabStrip.Children.Add(flowGraphSubBtn);

            Button accessLoggingSubBtn = WidgetTheme.MakeCardDeckTabButton(
                "⛨ Local System",
                WidgetTheme.BrushTextSecondary,
                Brushes.Transparent,
                Brushes.Transparent,
                new Thickness(9, 5, 9, 5));
            accessLoggingSubBtn.FontSize = 11.8;
            accessLoggingSubBtn.Click += delegate { SwitchTrafficAnalysisSubView(1, false); };
            _trafficSubTabBtns[1] = accessLoggingSubBtn;
            subTabStrip.Children.Add(accessLoggingSubBtn);

            Button dataTransferSubBtn = WidgetTheme.MakeCardDeckTabButton(
                "⇅ Data Tracker",
                WidgetTheme.BrushTextSecondary,
                Brushes.Transparent,
                Brushes.Transparent,
                new Thickness(9, 5, 9, 5));
            dataTransferSubBtn.FontSize = 11.8;
            dataTransferSubBtn.Click += delegate { SwitchTrafficAnalysisSubView(2, true); };
            _trafficSubTabBtns[2] = dataTransferSubBtn;
            subTabStrip.Children.Add(dataTransferSubBtn);

            Button heatmapsSubBtn = WidgetTheme.MakeCardDeckTabButton(
                "▣ Heatmaps",
                WidgetTheme.BrushTextSecondary,
                Brushes.Transparent,
                Brushes.Transparent,
                new Thickness(9, 5, 9, 5));
            heatmapsSubBtn.FontSize = 11.8;
            heatmapsSubBtn.Click += delegate { SwitchTrafficAnalysisSubView(3, true); };
            _trafficSubTabBtns[3] = heatmapsSubBtn;
            subTabStrip.Children.Add(heatmapsSubBtn);

            Grid.SetColumn(subTabStrip, 0);
            subNavGrid.Children.Add(subTabStrip);

            TextBlock subHint = WidgetTheme.MakeSingleLineText(
                "Network Traffic Analysis · Local System Analysis · Data Tracker · Forensic Heatmaps",
                10.8,
                FontWeights.SemiBold,
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.FontMono);
            subHint.HorizontalAlignment = HorizontalAlignment.Right;
            subHint.VerticalAlignment = VerticalAlignment.Center;
            subHint.Margin = new Thickness(12, 0, 2, 4);
            Grid.SetColumn(subHint, 1);
            subNavGrid.Children.Add(subHint);

            subNavBorder.Child = subNavGrid;
            Grid.SetRow(subNavBorder, 0);
            host.Children.Add(subNavBorder);

            Grid stage = new Grid();
            _forensicsWorkspace = new ForensicsWorkspaceControl(
                this,
                RunForensicInvestigation,
                SetFooterNotice,
                null);
            _forensicsWorkspace.SetNetworkPolicyActionHandler(HandleForensicsMapBlockOrAllow);
            BuildAccessLoggingPanel();
            _accessWorkspace.Visibility = Visibility.Collapsed;
            _forensicTransferPanel = new ForensicDataTransferPanel(
                RequestForensicTransferQuery,
                InvestigateProcessAndOpenForensics,
                SetFooterNotice);
            _forensicTransferPanel.Visibility = Visibility.Collapsed;
            _forensicHeatmapsWorkspace = new ForensicHeatmapsWorkspaceControl(
                RequestForensicHeatmapsQuery,
                InvestigateProcessAndOpenForensics,
                SetFooterNotice);

            FrameworkElement[] rawSubViews = new FrameworkElement[]
            {
                _forensicsWorkspace,
                _accessWorkspace,
                _forensicTransferPanel,
                _forensicHeatmapsWorkspace
            };
            _trafficSubViewBorders = new Border[rawSubViews.Length];
            for (int sv = 0; sv < rawSubViews.Length; sv++)
            {
                rawSubViews[sv].Visibility = Visibility.Visible;
                Border subWrap = new Border
                {
                    CornerRadius = new CornerRadius(0, 0, 6, 6),
                    BorderThickness = new Thickness(1.7),
                    Padding = new Thickness(8, 7, 8, 7),
                    Visibility = sv == 0 ? Visibility.Visible : Visibility.Collapsed,
                    Child = rawSubViews[sv]
                };
                SurfaceThemePalette.ApplyShadedSurfaceToContainer(subWrap, subWrap, SurfaceColorCatalog.GetForensicsSubTabSurfaceKey(sv));
                _trafficSubViewBorders[sv] = subWrap;
                stage.Children.Add(subWrap);
            }
            Grid.SetRow(stage, 1);
            host.Children.Add(stage);

            SyncTrafficAnalysisSubTabStyles();
            return host;
        }

        public void SwitchTrafficAnalysisSubView(int subIndex, bool autoQueryIfHistory)
        {
            if (subIndex < 0 || subIndex > 3) subIndex = 0;
            _trafficSubViewIndex = subIndex;
            if (_trafficSubViewBorders != null)
            {
                for (int i = 0; i < _trafficSubViewBorders.Length; i++)
                {
                    if (_trafficSubViewBorders[i] != null)
                    {
                        _trafficSubViewBorders[i].Visibility = (i == _trafficSubViewIndex) ? Visibility.Visible : Visibility.Collapsed;
                    }
                }
            }
            if (_forensicsWorkspace != null)
            {
                _forensicsWorkspace.Visibility = _trafficSubViewIndex == 0 ? Visibility.Visible : Visibility.Collapsed;
            }
            if (_accessWorkspace != null)
            {
                _accessWorkspace.Visibility = _trafficSubViewIndex == 1 ? Visibility.Visible : Visibility.Collapsed;
            }
            if (_forensicTransferPanel != null)
            {
                _forensicTransferPanel.Visibility = _trafficSubViewIndex == 2 ? Visibility.Visible : Visibility.Collapsed;
            }
            if (_forensicHeatmapsWorkspace != null)
            {
                _forensicHeatmapsWorkspace.Visibility = _trafficSubViewIndex == 3 ? Visibility.Visible : Visibility.Collapsed;
            }
            SyncTrafficAnalysisSubTabStyles();
            SyncTopDataPillHighlight();
            SyncUnifiedTopSubTabsBar();

            if (_trafficSubViewIndex == 1 && !_accessShowcaseLocked && _accessWorkspace != null)
            {
                _accessWorkspace.RequestQueryNow(false);
            }
            else if (_trafficSubViewIndex == 2 && (autoQueryIfHistory || !_forensicTransferPanel.HasLoadedReport) && !_forensicTransferShowcaseLocked && _forensicTransferPanel != null)
            {
                _forensicTransferPanel.ExecuteQueryNow();
            }
            else if (_trafficSubViewIndex == 3 && !_forensicHeatmapsShowcaseLocked && _forensicHeatmapsWorkspace != null)
            {
                _forensicHeatmapsWorkspace.ExecuteQueryNow();
            }
        }

        private void SyncTrafficAnalysisSubTabStyles()
        {
            if (_forensicsSubNavBorder != null)
            {
                SurfaceThemePalette.ApplyTabBannerStrip(_forensicsSubNavBorder, "banner.sub_tabs");
            }
            if (_trafficSubTabBtns == null || _trafficSubTabBtns.Length < 2) return;
            for (int i = 0; i < _trafficSubTabBtns.Length; i++)
            {
                Button b = _trafficSubTabBtns[i];
                if (b == null) continue;
                bool active = (i == _trafficSubViewIndex);
                string subKey = SurfaceColorCatalog.GetForensicsSubTabSurfaceKey(i);
                SurfaceThemePalette.StyleNavigationTabButton(b, subKey, active, true);
                if (_trafficSubViewBorders != null && i < _trafficSubViewBorders.Length && _trafficSubViewBorders[i] != null)
                {
                    SurfaceThemePalette.ApplyShadedSurfaceToContainer(_trafficSubViewBorders[i], _trafficSubViewBorders[i], subKey);
                }
            }
            if (_forensicHeatmapsWorkspace != null)
            {
                _forensicHeatmapsWorkspace.SelectHeatmapMode(_forensicHeatmapsWorkspace.ActiveModeIndex);
            }
            if (_accessWorkspace != null)
            {
                _accessWorkspace.SyncDockSectionButtonsVisual();
            }
        }

        private void SyncTopDataPillHighlight()
        {
            if (_expTotalDataBtn == null) return;
            bool dataHistoryActive = (_activeTabIndex == 5 && _trafficSubViewIndex == 2);
            _expTotalDataBtn.BorderBrush = dataHistoryActive ? WidgetTheme.BrushCyan : WidgetTheme.BrushBorderBright;
            _expTotalDataBtn.BorderThickness = dataHistoryActive ? new Thickness(1.6) : new Thickness(1.0);
        }

        private void RequestForensicTransferQuery(string startUtcIso, string endUtcIso, string searchFilter, string interfaceFilter)
        {
            if (_forensicTransferShowcaseLocked) return;
            SendBackendCommandAsync(
                new IpcRequest
                {
                    Command = "QUERY_FORENSIC_TRANSFERS",
                    StartIso = startUtcIso ?? "",
                    EndIso = endUtcIso ?? "",
                    Key = searchFilter ?? "",
                    ServiceFilter = interfaceFilter ?? "ALL",
                    Minutes = 1500
                },
                delegate(IpcResponse r)
                {
                    if (_forceExit || _forensicTransferShowcaseLocked) return;
                    if (r != null && r.Ok && r.ForensicTransferReport != null && _forensicTransferPanel != null)
                    {
                        _forensicTransferPanel.ApplyReport(r.ForensicTransferReport);
                    }
                });
        }

        public void InjectForensicTransferShowcaseReport(ForensicTransferQueryReport rep, bool lockShowcase)
        {
            _forensicTransferShowcaseLocked = lockShowcase;
            if (_forensicTransferPanel != null && rep != null)
            {
                _forensicTransferPanel.ApplyReport(rep);
            }
        }

        private void RequestForensicHeatmapsQuery(string startUtcIso, string endUtcIso, string searchFilter, bool useLocalTimezone)
        {
            if (_forensicHeatmapsShowcaseLocked) return;
            SendBackendCommandAsync(
                new IpcRequest
                {
                    Command = "QUERY_FORENSIC_HEATMAPS",
                    StartIso = startUtcIso ?? "",
                    EndIso = endUtcIso ?? "",
                    Key = searchFilter ?? "",
                    BoolFlag = useLocalTimezone
                },
                delegate(IpcResponse r)
                {
                    if (_forceExit || _forensicHeatmapsShowcaseLocked) return;
                    if (r != null && r.Ok && r.ForensicHeatmapReport != null && _forensicHeatmapsWorkspace != null)
                    {
                        _forensicHeatmapsWorkspace.ApplyReport(r.ForensicHeatmapReport);
                    }
                });
        }

        public void InjectForensicHeatmapsShowcaseReport(ForensicHeatmapReport rep, bool lockShowcase)
        {
            _forensicHeatmapsShowcaseLocked = lockShowcase;
            if (_forensicHeatmapsWorkspace != null && rep != null)
            {
                _forensicHeatmapsWorkspace.ApplyReport(rep);
            }
        }

        public void InvestigateProcessAndOpenForensics(int pid, string processDisplay, string processPath)
        {
            if (!IsLicenseTierAllowedInUi(2) ||
                !IsPermissionAllowedInUi(PermissionCatalog.PageForensicsNetwork) ||
                !IsPermissionAllowedInUi(PermissionCatalog.ForensicsInvestigateProcess))
            {
                SetFooterNotice("Access denied: Network Traffic & Process Forensics is restricted for your account.");
                return;
            }
            SelectTab(5);
            SwitchTrafficAnalysisSubView(0, false);
            if (_forensicsWorkspace != null)
            {
                _forensicsWorkspace.SetSearchTargetDisplay(pid, processDisplay, processPath);
            }
            if (IsVisible && !IsActive)
            {
                try { Activate(); } catch { }
            }
            RunForensicInvestigation(pid, processDisplay, processPath);
        }

        private void RunForensicInvestigation(int pid, string processName, string processPath)
        {
            DateTime? tfStartUtc = null;
            DateTime? tfEndUtc = null;
            if (_forensicsWorkspace != null)
            {
                string tfErr;
                if (!_forensicsWorkspace.TryGetActiveTimeframeUtc(out tfStartUtc, out tfEndUtc, out tfErr))
                {
                    SetFooterNotice(tfErr);
                    return;
                }
                _forensicsWorkspace.BeginLoadingState(pid, processName, processPath);
            }

            int reqSeq = System.Threading.Interlocked.Increment(ref _forensicQuerySeq);

            SetFooterNotice(string.Format("Running read-only forensic analysis on {0}{1}...",
                !string.IsNullOrEmpty(processName) ? processName : "process",
                pid > 0 ? (" (PID " + pid + ")") : ""));

            TelemetrySnapshot snapCopy = _lastSnapshot;
            ConnectionTrackerEngine engCopy = _localEngine;
            string baseDirCopy = _baseDir;

            System.Threading.ThreadPool.QueueUserWorkItem(delegate
            {
                ProcessForensicReport report = null;
                string errMsg = null;
                try
                {
                    report = ProcessForensicsAnalyzer.Analyze(pid, processName ?? "", processPath ?? "", engCopy, baseDirCopy, snapCopy, tfStartUtc, tfEndUtc);
                }
                catch (Exception ex)
                {
                    errMsg = ex.Message;
                }

                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_forceExit) return;
                    if (reqSeq != System.Threading.Interlocked.CompareExchange(ref _forensicQuerySeq, 0, 0))
                    {
                        return;
                    }
                    if (report != null)
                    {
                        if (_forensicsWorkspace != null)
                        {
                            _forensicsWorkspace.ApplyReport(report);
                        }
                        SetFooterNotice(string.Format("Forensic dossier ready: {0} (PID {1} · PPID {2}) — {3}",
                            report.ProcessName,
                            report.ProcessId,
                            report.ParentProcessId,
                            report.RunCountSummary));
                    }
                    else
                    {
                        if (_forensicsWorkspace != null)
                        {
                            _forensicsWorkspace.EndLoadingState();
                        }
                        SetFooterNotice(!string.IsNullOrEmpty(errMsg) ? errMsg : "Forensic investigation unavailable.");
                    }
                }));
            });
        }

        public void InjectForensicShowcaseReport(ProcessForensicReport rep)
        {
            if (_forensicsWorkspace != null && rep != null)
            {
                UpdateLayout();
                _forensicsWorkspace.AutoSizeAllCardsNow();
                _forensicsWorkspace.SetSearchTargetDisplay(rep.ProcessId, rep.ProcessName, rep.ExecutablePath);
                _forensicsWorkspace.ApplyReport(rep);
            }
        }

        public void OpenForensicNodePopupShowcase(string nodeId)
        {
            if (_forensicsWorkspace != null)
            {
                _forensicsWorkspace.OpenNodeDetailShowcase(nodeId);
            }
        }

        public void CloseForensicNodePopupShowcase()
        {
            if (_forensicsWorkspace != null)
            {
                _forensicsWorkspace.CloseExpandedGraphNodePopup();
            }
        }

        public void CollapseForensicGraphLegShowcase(string nodeId)
        {
            if (_forensicsWorkspace != null)
            {
                _forensicsWorkspace.CollapseGraphNodeLeg(nodeId);
            }
        }

        public void ExpandForensicGraphLegShowcase(string nodeId)
        {
            if (_forensicsWorkspace != null)
            {
                _forensicsWorkspace.ExpandCollapsedGraphNodeLeg(nodeId, true);
            }
        }

        public void ResizeForensicGraphCardShowcase(string nodeId, double width, double height)
        {
            if (_forensicsWorkspace != null)
            {
                _forensicsWorkspace.ResizeGraphNodeCard(nodeId, width, height);
            }
        }

        public void SaveForensicFlowGraphPhotoShowcase(string outputPath)
        {
            if (_forensicsWorkspace != null)
            {
                _forensicsWorkspace.SaveDisplayedFlowGraphToFile(outputPath);
            }
        }

        public VirusTotalWindow OpenVirusTotalShowcase(VirusTotalReport sampleVt)
        {
            return _forensicsWorkspace != null
                ? _forensicsWorkspace.OpenVirusTotalForCurrentBinary(sampleVt)
                : null;
        }

        // --- TAB 9: ACCESS LOGGING & MULTI-VIEWPOINT TOPOLOGY ---
        private Grid BuildAccessLoggingPanel()
        {
            _accessWorkspace = new AccessFlowWorkspaceControl(
                this,
                _baseDir,
                RequestAccessTopologyQuery,
                SetFooterNotice,
                InvestigateProcessAndOpenForensics);
            return _accessWorkspace;
        }

        // --- TAB 10: SETTINGS & HIGH-EFFICIENCY SOFTWARE LOGS MANAGER ---
        private Grid BuildSettingsPanel()
        {
            _settingsWorkspace = new SettingsWorkspaceControl(
                _baseDir,
                RequestLoadSoftwareLogStream,
                RequestSaveSoftwareLogPolicy,
                RequestRotateSoftwareLogsNow,
                SetFooterNotice);
            _settingsWorkspace.ConfigureLlmSettingsHandlers(
                RequestSaveLlmSettings,
                RequestTestLlmConnection);
            _settingsWorkspace.ConfigureCommsAndSecurityHandlers(
                RequestSaveCommsAndAlertsConfig,
                RequestTestEmergencyAlert,
                RequestTestDiscordBot,
                RequestScanGgufModel,
                RequestCdrDisarmGgufModel,
                RequestEnableEvent4688Audit,
                RequestGenerateForensicReport);
            _settingsWorkspace.SetAutoInstallLlamaHandler(RequestAutoInstallEmbeddedLlama);
            _settingsWorkspace.SetProvisionOfficialGgufHandler(RequestProvisionOfficialGgufModels);
            _settingsWorkspace.SetThreatVaultSettingsHandlers(
                RequestSaveThreatVaultSettings,
                delegate { SelectTab(12); },
                RequestEnableEvent4663Audit);
            _settingsWorkspace.SetControlWebcamWatchHandler(RequestControlWebcamWatch);
            _settingsWorkspace.ConfigureLicenseHandler(SubmitLicenseActivationFromUi);
            _settingsWorkspace.ConfigureSubscriptionAdminHandlers(
                delegate(IpcRequest subReq)
                {
                    if (_showcaseServiceMode) return null;
                    return SendPriorityBackendCommandOffLock(subReq, 6000);
                },
                delegate(ActiveAccountContextDto updatedCtx)
                {
                    ApplyActiveAccountContextToUi(updatedCtx, true);
                });
            return _settingsWorkspace;
        }

        // --- TAB 14: DEDICATED SUBSCRIPTION & MULTI-ACCOUNT ADMINISTRATION CONSOLE (TIER 2+) ---
        private Grid BuildAdminMainPanel()
        {
            _adminMainWorkspace = new SubscriptionAdminWorkspaceControl(
                delegate(IpcRequest subReq)
                {
                    if (_showcaseServiceMode) return new IpcResponse { Ok = false, Message = "Showcase mode active." };
                    return SendPriorityBackendCommandOffLock(subReq, 8000);
                },
                delegate(ActiveAccountContextDto updatedCtx)
                {
                    ApplyActiveAccountContextToUi(updatedCtx, true);
                },
                SetFooterNotice);
            _adminMainWorkspace.SetLogsReportSyncHandler(delegate(SoftwareLogsOverviewReport syncedRep)
            {
                if (syncedRep != null && _settingsWorkspace != null)
                {
                    _settingsWorkspace.ApplyReport(syncedRep);
                }
            });
            _adminMainWorkspace.Margin = new Thickness(8, 7, 8, 7);
            return _adminMainWorkspace;
        }

        public IpcResponse SubmitLicenseActivationFromUi(string customerId, string tier, string expirationUtc, string licenseKey)
        {
            if (!EnsureAdminAuthorizedInteractive("Activate WinSecurePC Commercial License"))
            {
                return new IpcResponse
                {
                    Ok = false,
                    AuthRequired = true,
                    Message = "Windows Administrator authorization was cancelled."
                };
            }

            IpcRequest req = new IpcRequest
            {
                Command = "ACTIVATE_LICENSE",
                Key = customerId,
                Extra = tier,
                StartIso = expirationUtc,
                Value = licenseKey,
                AdminTicket = _adminSessionTicket
            };

            IpcResponse resp = SendPriorityBackendCommandOffLock(req, 15000);
            if (resp != null && resp.AuthRequired)
            {
                if (EnsureAdminAuthorizedInteractive("Activate WinSecurePC Commercial License"))
                {
                    req.AdminTicket = _adminSessionTicket;
                    resp = SendPriorityBackendCommandOffLock(req, 15000);
                }
            }

            if (resp != null && resp.Ok && resp.Snapshot != null)
            {
                _lastSnapshot = resp.Snapshot;
                ApplySnapshotToUi();
            }
            else if (resp != null && resp.LicenseStatus != null)
            {
                if (_lastSnapshot != null) _lastSnapshot.LicenseStatus = resp.LicenseStatus;
                SyncLicenseEntitlementStateFromSnapshot(resp.LicenseStatus);
            }

            return resp ?? new IpcResponse { Ok = false, Message = "Could not reach WinSecurePCService." };
        }

        public void SyncLicenseEntitlementStateFromSnapshot(LicenseStatusSnapshotDto lic)
        {
            UiReentrancyGuard.ScopeToken licGuard;
            if (!UiReentrancyGuard.TryEnter("ui.main.sync_license", 1, out licGuard, _baseDir))
            {
                return;
            }
            using (licGuard)
            {
                SyncLicenseEntitlementStateFromSnapshotCore(lic);
            }
        }

        private void SyncLicenseEntitlementStateFromSnapshotCore(LicenseStatusSnapshotDto lic)
        {
            if (lic == null)
            {
                // Keep UI unlocked while initial snapshot is still connecting or during showcase render
                _isFullLicenseLocked = false;
                if (_licenseFullLockOverlay != null) _licenseFullLockOverlay.Visibility = Visibility.Collapsed;
                return;
            }

            if (!lic.IsLicensed)
            {
                _isFullLicenseLocked = true;
                _activeLicenseTierLevel = 0;

                if (_isBannerMode)
                {
                    ExpandToMainWindow();
                }

                CloseHeaderInterfacesDropdown();
                if (_warmachineBottomBanner != null)
                {
                    _warmachineBottomBanner.CloseAllPopovers();
                    _warmachineBottomBanner.BottomRowElement.Visibility = Visibility.Collapsed;
                }

                if (_licenseFullLockOverlay != null)
                {
                    _licenseFullLockOverlay.SyncFromLicenseStatus(lic);
                    _licenseFullLockOverlay.Visibility = Visibility.Visible;
                }
                if (_mandatoryAuthOverlay != null)
                {
                    _mandatoryAuthOverlay.Visibility = Visibility.Collapsed;
                }
                return;
            }

            _isFullLicenseLocked = false;
            _activeLicenseTierLevel = lic.TierLevel;

            if (_licenseFullLockOverlay != null)
            {
                _licenseFullLockOverlay.Visibility = Visibility.Collapsed;
                _licenseFullLockOverlay.SyncFromLicenseStatus(lic);
            }
            SyncMandatoryAuthGateVisibility();

            if (_settingsWorkspace != null)
            {
                _settingsWorkspace.SyncLicenseStatus(lic);
            }

            RefreshMainSidebarTabVisibility();

            bool proAllowed = IsLicenseTierAllowedInUi(2);
            Visibility proBtnVis = proAllowed ? Visibility.Visible : Visibility.Collapsed;
            if (_liveAnalyzeBtn != null) _liveAnalyzeBtn.Visibility = proBtnVis;
            if (_blockedAnalyzeBtn != null) _blockedAnalyzeBtn.Visibility = proBtnVis;
            if (_loggingAnalyzeBtn != null) _loggingAnalyzeBtn.Visibility = proBtnVis;
            if (_trayForensicsNetworkItem != null) _trayForensicsNetworkItem.Visible = proAllowed;
            if (_trayForensicsLocalItem != null) _trayForensicsLocalItem.Visible = proAllowed;
            if (_nicDropdownFooterNote != null)
            {
                _nicDropdownFooterNote.Text = proAllowed
                    ? "Top header displays the connection carrying current traffic by default · Click Forensics on any NIC to filter its transfers"
                    : "Top header displays the connection carrying current traffic by default · Click Copy on any NIC to copy IP, MAC & speed";
            }

            if (_lastSnapshot != null)
            {
                SyncLlmDashboardVisibilityAndControls(_lastSnapshot.LlmStatus);
            }
            else if (_activeLicenseTierLevel < 3 && _warmachineBottomBanner != null)
            {
                _warmachineBottomBanner.CloseAllPopovers();
                _warmachineBottomBanner.BottomRowElement.Visibility = Visibility.Collapsed;
            }

            int activeReq = PqcLicenseManager.GetRequiredTierForMainTab(_activeTabIndex);
            if (_activeLicenseTierLevel < activeReq)
            {
                int safeTab = ResolveSafeFallbackMainTab();
                if (safeTab != _activeTabIndex)
                {
                    SelectTab(safeTab);
                }
            }

            if (_executiveDashboardWorkspace != null)
            {
                _executiveDashboardWorkspace.SyncActiveTierGating();
            }
        }

        public void RefreshMainSidebarTabVisibility()
        {
            if (_tabButtons == null || _baseTabTitles == null) return;
            for (int i = 0; i < _tabButtons.Length && i < _baseTabTitles.Length; i++)
            {
                Button btn = _tabButtons[i];
                if (btn == null) continue;
                int reqTier = PqcLicenseManager.GetRequiredTierForMainTab(i);
                bool tierAllowed = (_activeLicenseTierLevel <= 0) || (_activeLicenseTierLevel >= reqTier);
                bool permAllowed = IsPermissionAllowedInUi(PermissionCatalog.GetPermissionForMainTab(i));
                if (i == 14 && _activeAccountContext != null && _activeAccountContext.IsAuthenticated && !_activeAccountContext.IsPlatformOwner)
                {
                    permAllowed = permAllowed && _activeAccountContext.CanOpenAdminConsole;
                }
                bool allowed = tierAllowed && permAllowed;

                if (i == 11)
                {
                    bool llmVisible = allowed && IsLlmActivatedNow();
                    btn.Visibility = llmVisible ? Visibility.Visible : Visibility.Collapsed;
                    if (!llmVisible)
                    {
                        btn.Content = _baseTabTitles[i];
                    }
                }
                else
                {
                    btn.Content = _baseTabTitles[i];
                    btn.Visibility = allowed ? Visibility.Visible : Visibility.Collapsed;
                }
            }
        }

        public bool IsPermissionAllowedInUi(string permissionId)
        {
            if (string.IsNullOrEmpty(permissionId)) return true;
            if (_activeAccountContext == null) return true;
            if (!_activeAccountContext.IsAuthenticated)
            {
                return string.Equals(permissionId, PermissionCatalog.PageAbout, StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(permissionId, PermissionCatalog.PageSettingsLicense, StringComparison.OrdinalIgnoreCase);
            }
            if (_activeAccountContext.IsPlatformOwner) return true;
            if (_activeAccountContext.AllowedPermissionIds == null) return false;
            for (int i = 0; i < _activeAccountContext.AllowedPermissionIds.Count; i++)
            {
                if (string.Equals(_activeAccountContext.AllowedPermissionIds[i], permissionId, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private void SyncMandatoryAuthGateVisibility()
        {
            if (_mandatoryAuthOverlay == null) return;
            if (_showcaseServiceMode || _isFullLicenseLocked)
            {
                if (_mandatoryAuthOverlay.Visibility != Visibility.Collapsed)
                {
                    _mandatoryAuthOverlay.Visibility = Visibility.Collapsed;
                }
                SyncCompactAuthWindowMode(false);
                return;
            }
            bool mustAuthenticate = _isConsoleLockedByMinimize || (_activeAccountContext != null && !_activeAccountContext.IsAuthenticated);
            if (mustAuthenticate)
            {
                // Keep compact Always-on-Top banner minimized when locked by minimization (only auto-expand on very first install setup)
                if (_isBannerMode && !_isTransitioningToMinimizedBanner && _activeAccountContext != null && _activeAccountContext.RequiresInitialSuperAdminSetup)
                {
                    ExpandToMainWindow();
                }
                CloseHeaderInterfacesDropdown();
                if (_warmachineBottomBanner != null)
                {
                    _warmachineBottomBanner.CloseAllPopovers();
                }
                if (_activeAccountContext != null)
                {
                    _mandatoryAuthOverlay.SyncFromAccountContext(_activeAccountContext);
                }
                bool newlyShown = (_mandatoryAuthOverlay.Visibility != Visibility.Visible);
                _mandatoryAuthOverlay.Visibility = Visibility.Visible;
                SyncCompactAuthWindowMode(newlyShown);
            }
            else
            {
                _mandatoryAuthOverlay.Visibility = Visibility.Collapsed;
                SyncCompactAuthWindowMode(false);
            }
        }

        public void SyncCompactAuthWindowMode(bool centerOnMonitorIfEntering)
        {
            if (_mandatoryAuthOverlay == null) return;
            bool wantCompactAuth = !_isBannerMode &&
                                   !_isTransitioningToMinimizedBanner &&
                                   !_isFullLicenseLocked &&
                                   _mandatoryAuthOverlay.Visibility == Visibility.Visible;

            if (wantCompactAuth)
            {
                bool entering = !_isCompactAuthWindowMode;
                if (entering && !_isHiddenInTray && !_isFullScreen)
                {
                    CaptureCurrentExpandedBounds();
                }
                _isCompactAuthWindowMode = true;

                // Ensure _bannerRoot is hidden and _expandedRoot (which hosts _mandatoryAuthOverlay!) is visible
                // whenever transitioning from Minimized HUD Banner mode into the Compact 3D Login Screen!
                if (_bannerRoot != null) _bannerRoot.Visibility = Visibility.Collapsed;
                if (_expandedRoot != null) _expandedRoot.Visibility = Visibility.Visible;
                if (_headerBorder != null) _headerBorder.Visibility = Visibility.Collapsed;
                if (_emergencyLockdownBanner != null) _emergencyLockdownBanner.Visibility = Visibility.Collapsed;
                if (_expContentHost != null) _expContentHost.Visibility = Visibility.Collapsed;
                if (_expFooterBorder != null) _expFooterBorder.Visibility = Visibility.Collapsed;
                if (_warmachineBottomBanner != null)
                {
                    _warmachineBottomBanner.CloseAllPopovers();
                    _warmachineBottomBanner.BottomRowElement.Visibility = Visibility.Collapsed;
                }
                if (_liveAiAvatarDock != null)
                {
                    _liveAiAvatarDock.Visibility = Visibility.Collapsed;
                }

                if (_outerBorder != null)
                {
                    _outerBorder.CornerRadius = new CornerRadius(12);
                    _outerBorder.BorderThickness = new Thickness(1.0);
                    _outerBorder.BorderBrush = new SolidColorBrush(Color.FromArgb(115, 34, 211, 238));
                    _outerBorder.Background = new SolidColorBrush(Color.FromRgb(4, 8, 16));
                }

                ApplyWindowChromeForCurrentMode();
                UpdateCompactAuthWindowAutoSizeAndBounds(entering || centerOnMonitorIfEntering);
            }
            else if (_isCompactAuthWindowMode)
            {
                _isCompactAuthWindowMode = false;

                if (_headerBorder != null) _headerBorder.Visibility = Visibility.Visible;
                if (_expContentHost != null) _expContentHost.Visibility = Visibility.Visible;
                if (_expFooterBorder != null) _expFooterBorder.Visibility = Visibility.Visible;
                if (_outerBorder != null && !_isBannerMode)
                {
                    _outerBorder.CornerRadius = new CornerRadius(_isFullScreen ? 0 : 10);
                    _outerBorder.BorderThickness = new Thickness(2.2);
                    _outerBorder.BorderBrush = WidgetTheme.BrushRoyalPurpleOutline;
                    _outerBorder.Background = WidgetTheme.BrushWindowBg;
                }

                if (!_isBannerMode && !_isTransitioningToMinimizedBanner)
                {
                    ApplyWindowChromeForCurrentMode();
                    ApplyWindowModeLayout(!_hasSavedExpandedPosition, false);
                    if (!_initialAutoWidthApplied && !_isHiddenInTray && !_isFullScreen)
                    {
                        _initialAutoWidthApplied = true;
                        AutoFitWindowWidthToDisplayedColumns(true);
                    }
                    if (_lastSnapshot != null)
                    {
                        SyncEmergencyLockdownVisualState(_lastSnapshot);
                        SyncLlmDashboardVisibilityAndControls(_lastSnapshot.LlmStatus);
                    }
                    SyncAiAvatarDockVisibility();
                }
            }
        }

        public void UpdateCompactAuthWindowAutoSizeAndBounds(bool centerOnMonitor)
        {
            if (!_isCompactAuthWindowMode || _isBannerMode || _mandatoryAuthOverlay == null || _outerBorder == null) return;
            Rect work = GetCurrentMonitorWorkArea();

            double maxAvailW = Math.Max(420.0, work.Width - 16.0);
            double maxAvailH = Math.Max(360.0, work.Height - 16.0);
            Size desired = _mandatoryAuthOverlay.MeasureRequiredCompactWindowSize();

            Thickness bt = _outerBorder.BorderThickness;
            Thickness bp = _outerBorder.Padding;
            double rawW = desired.Width + bt.Left + bt.Right + bp.Left + bp.Right;
            double rawH = desired.Height + bt.Top + bt.Bottom + bp.Top + bp.Bottom;

            double frameDeltaW = 0.0;
            double frameDeltaH = 0.0;
            if (IsVisible && _outerBorder.ActualWidth > 40.0 && Width > _outerBorder.ActualWidth + 0.5)
            {
                double dw = Width - _outerBorder.ActualWidth;
                if (dw > 0.0 && dw <= 24.0) frameDeltaW = dw;
            }
            if (IsVisible && _outerBorder.ActualHeight > 40.0 && Height > _outerBorder.ActualHeight + 0.5)
            {
                double dh = Height - _outerBorder.ActualHeight;
                if (dh > 0.0 && dh <= 24.0) frameDeltaH = dh;
            }

            double finalW = Math.Ceiling(WidgetTheme.ClampSafe(rawW + frameDeltaW, 420.0, maxAvailW));
            double finalH = Math.Ceiling(WidgetTheme.ClampSafe(rawH + frameDeltaH + 2.0, 260.0, maxAvailH));

            _suppressSizeTracking = true;
            try
            {
                ResizeMode = ResizeMode.NoResize;
                MinWidth = 0;
                MinHeight = 0;
                MaxWidth = double.PositiveInfinity;
                MaxHeight = double.PositiveInfinity;

                Width = finalW;
                Height = finalH;
                MinWidth = finalW;
                MinHeight = finalH;

                if (centerOnMonitor || double.IsNaN(Left) || double.IsNaN(Top))
                {
                    Left = Math.Round(WidgetTheme.ClampSafe(work.Left + ((work.Width - finalW) / 2.0), work.Left + 6.0, work.Right - finalW - 6.0));
                    Top = Math.Round(WidgetTheme.ClampSafe(work.Top + ((work.Height - finalH) / 2.0), work.Top + 6.0, work.Bottom - finalH - 6.0));
                }
                else
                {
                    Left = Math.Round(WidgetTheme.ClampSafe(Left, work.Left + 6.0, work.Right - finalW - 6.0));
                    Top = Math.Round(WidgetTheme.ClampSafe(Top, work.Top + 6.0, work.Bottom - finalH - 6.0));
                }
            }
            finally
            {
                _suppressSizeTracking = false;
            }
        }

        public bool IsMainTabAllowedForCurrentAccount(int tabIndex)
        {
            bool permAllowed = IsPermissionAllowedInUi(PermissionCatalog.GetPermissionForMainTab(tabIndex));
            if (tabIndex == 14 && _activeAccountContext != null && _activeAccountContext.IsAuthenticated && !_activeAccountContext.IsPlatformOwner)
            {
                permAllowed = permAllowed && _activeAccountContext.CanOpenAdminConsole;
            }
            return permAllowed;
        }

        private int ResolveSafeFallbackMainTab()
        {
            int[] candidates = new int[] { 13, 0, 7, 1, 2, 10, 6 };
            for (int c = 0; c < candidates.Length; c++)
            {
                int cand = candidates[c];
                int reqTier = PqcLicenseManager.GetRequiredTierForMainTab(cand);
                bool tierAllowed = (_activeLicenseTierLevel <= 0) || (_activeLicenseTierLevel >= reqTier);
                if (tierAllowed && IsMainTabAllowedForCurrentAccount(cand))
                {
                    return cand;
                }
            }
            return 6; // About tab is Tier 1 and universally permitted across all auth states
        }

        public void SetShowcaseServiceModeForVerification(bool showcaseMode, ConnectionTrackerEngine localBackendOptional = null)
        {
            _showcaseServiceMode = showcaseMode;
            if (localBackendOptional != null)
            {
                _forceIsolatedLocalBackendForVerify = true;
                _usingRemoteService = false;
                _localEngine = localBackendOptional;
            }
            else
            {
                _forceIsolatedLocalBackendForVerify = false;
            }
        }

        public void ApplyActiveAccountContextToUi(ActiveAccountContextDto ctx)
        {
            ApplyActiveAccountContextToUi(ctx, false);
        }

        public void ApplyActiveAccountContextToUi(ActiveAccountContextDto ctx, bool skipAdminWorkspaceRefresh)
        {
            UiReentrancyGuard.ScopeToken ctxGuard;
            if (!UiReentrancyGuard.TryEnter("ui.main.apply_account_ctx", 1, out ctxGuard, _baseDir))
            {
                return;
            }
            using (ctxGuard)
            {
                string nextSignature = UiReentrancyGuard.ComputeAccountContextSignature(ctx);
                bool contextSignatureChanged = !string.Equals(nextSignature, _lastAppliedAccountContextSignature, StringComparison.Ordinal);
                _lastAppliedAccountContextSignature = nextSignature;
                _activeAccountContext = ctx;

                SyncMandatoryAuthGateVisibility();
                if (_hdrAccountBadgeBtn != null)
                {
                    if (ctx != null && ctx.IsAuthenticated)
                    {
                        string roleShort = (ctx.IsPlatformOwner || string.Equals(ctx.Role, SubscriptionRoles.PlatformOwner, StringComparison.OrdinalIgnoreCase))
                            ? "Platform Owner"
                            : (string.Equals(ctx.Role, SubscriptionRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase)
                                ? "Super Admin"
                                : (string.Equals(ctx.Role, SubscriptionRoles.Admin, StringComparison.OrdinalIgnoreCase) ? "Admin" : "User"));
                        _hdrAccountBadgeBtn.Content = "👤 " + ctx.Username + " · " + roleShort;
                    }
                    else
                    {
                        _hdrAccountBadgeBtn.Content = "👤 Sign In";
                    }
                }

                if (_settingsWorkspace != null)
                {
                    _settingsWorkspace.SyncAccountPermissions(ctx);
                }

                if (_tacticalSubToolbar != null)
                {
                    _tacticalSubToolbar.Visibility = IsPermissionAllowedInUi(PermissionCatalog.FirewallQuickBlock)
                        ? Visibility.Visible
                        : Visibility.Collapsed;
                }
                if (_emergencyStopSignBtn != null)
                {
                    _emergencyStopSignBtn.Visibility = IsPermissionAllowedInUi(PermissionCatalog.FirewallEmergencyLockdown)
                        ? Visibility.Visible
                        : Visibility.Collapsed;
                }
                if (_hdrAckAlertsBtn != null)
                {
                    _hdrAckAlertsBtn.Visibility = IsPermissionAllowedInUi(PermissionCatalog.AlertsAcknowledge)
                        ? Visibility.Visible
                        : Visibility.Collapsed;
                }

                if (_trafficSubTabBtns != null)
                {
                    for (int s = 0; s < _trafficSubTabBtns.Length; s++)
                    {
                        if (_trafficSubTabBtns[s] == null) continue;
                        bool subOk = IsLicenseTierAllowedInUi(2) && IsPermissionAllowedInUi(PermissionCatalog.GetPermissionForForensicsSubTab(s));
                        _trafficSubTabBtns[s].Visibility = subOk ? Visibility.Visible : Visibility.Collapsed;
                    }
                }

                if (_trayForensicsNetworkItem != null)
                {
                    _trayForensicsNetworkItem.Visible = IsLicenseTierAllowedInUi(2) && IsPermissionAllowedInUi(PermissionCatalog.PageForensicsNetwork);
                }
                if (_trayForensicsLocalItem != null)
                {
                    _trayForensicsLocalItem.Visible = IsLicenseTierAllowedInUi(2) && IsPermissionAllowedInUi(PermissionCatalog.PageForensicsLocal);
                }

                if (_lastSnapshot != null && _lastSnapshot.LicenseStatus != null)
                {
                    SyncLicenseEntitlementStateFromSnapshot(_lastSnapshot.LicenseStatus);
                }
                else
                {
                    RefreshMainSidebarTabVisibility();
                }

                SyncUnifiedTopSubTabsBar();

                if (ctx != null && ctx.IsAuthenticated)
                {
                    _isConsoleLockedByMinimize = false;
                }

                // Only bounce active tab for authenticated users whose permissions were revoked —
                // never clobber the active tab to About (Tab 6) while unauthenticated at the login gate!
                if (ctx != null && !ctx.IsAuthenticated)
                {
                    // Keep _activeTabIndex intact (defaulting to Dashboard Tab 13 upon login)
                }
                else if (!IsMainTabAllowedForCurrentAccount(_activeTabIndex))
                {
                    int fallbackTab = ResolveSafeFallbackMainTab();
                    if (fallbackTab != _activeTabIndex)
                    {
                        SelectTab(fallbackTab);
                    }
                }
                else if (_activeTabIndex == 14 &&
                         !skipAdminWorkspaceRefresh &&
                         contextSignatureChanged &&
                         _adminMainWorkspace != null &&
                         !_adminMainWorkspace.IsRefreshingOverview &&
                         !_showcaseServiceMode)
                {
                    _adminMainWorkspace.RequestRefreshOverview(null);
                }
            }
        }

        private void OpenAccountSignInDialog()
        {
            Window ownerWin = IsVisible && WindowState != WindowState.Minimized ? this : null;
            AccountSignInWindow dlg = new AccountSignInWindow(
                ownerWin,
                _activeAccountContext,
                delegate(IpcRequest r) { return SendPriorityBackendCommandOffLock(r, 6000); },
                delegate(string tok, ActiveAccountContextDto ctx)
                {
                    bool wasNewLogin = !string.IsNullOrEmpty(tok) && ctx != null && ctx.IsAuthenticated;
                    if (tok != null)
                    {
                        _activeAccountSessionToken = tok;
                    }
                    ApplyActiveAccountContextToUi(ctx);
                    if (wasNewLogin)
                    {
                        EnsureFullScreenAfterLogin();
                        int defTab = (IsLicenseTierAllowedInUi(1) && IsMainTabAllowedForCurrentAccount(13)) ? 13 : ResolveSafeFallbackMainTab();
                        SelectTab(defTab);
                        RestoreParkedSecondaryWindowsAfterUnlock();
                    }
                    SetFooterNotice(ctx != null
                        ? ("Active session switched to '" + ctx.Username + "' (" + ctx.Role + " · " + ctx.PlanDisplayName + ").")
                        : "Account session updated.");
                },
                delegate(FirstLoginMfaEnrollmentChallengeDto firstMfa, string notice)
                {
                    if (_mandatoryAuthOverlay != null && firstMfa != null)
                    {
                        _mandatoryAuthOverlay.Visibility = Visibility.Visible;
                        _mandatoryAuthOverlay.EnterFirstLoginMandatoryMfaSetup(firstMfa, notice);
                    }
                });
            dlg.ShowDialog();
        }

        // --- TAB 12: v5.0.1 THREAT VAULT, MULTI-PROFILE TRIP WIRES, DECOY PORT SANDBOX & WHITEPAPERS ---
        private Grid BuildThreatVaultPanel()
        {
            _threatVaultWorkspace = new ThreatVaultWorkspaceControl(
                this,
                _baseDir,
                RequestRefreshThreatVaultOverview,
                RequestRebuildSystemBaseline,
                RequestRegenerateTripwire,
                RequestQuarantineFileToVault,
                RequestRevealSpecimenPassword,
                RequestExportEncryptedSpecimen,
                RequestDeleteVaultSpecimen,
                RequestArchiveVaultPqcBundle,
                RequestExportWhitePaperMarkdown,
                SetFooterNotice);
            _threatVaultWorkspace.SetRestorePqcBundleHandler(RequestRestoreVaultPqcBundle);
            _threatVaultWorkspace.SetFrozenProcessActionHandler(RequestFrozenProcessAction);
            return _threatVaultWorkspace;
        }

        // --- TAB 13: v6.2.0 CUSTOMIZABLE TIMEFRAME-FOCUSED ANALYST & FORENSICS MAIN DASHBOARD ---
        private Grid BuildExecutiveDashboardPanel()
        {
            _executiveDashboardWorkspace = new ExecutiveDashboardWorkspaceControl(
                this,
                _baseDir,
                delegate { return _activeLicenseTierLevel > 0 ? _activeLicenseTierLevel : 4; },
                NavigateFromExecutiveDashboard,
                RequestExecutiveDashboardTelemetryQuery,
                OpenDomainInfraLookupFromDashboard,
                SetFooterNotice);
            return _executiveDashboardWorkspace;
        }

        private void NavigateFromExecutiveDashboard(string routeKey)
        {
            string key = (routeKey ?? "").Trim().ToLowerInvariant();
            if (key == "live") { SelectTab(0); return; }
            if (key == "blocked") { SelectTab(1); return; }
            if (key == "logging") { SelectTab(2); return; }
            if (key == "policies") { SelectTab(3); return; }
            if (key == "forensics_network")
            {
                if (_forensicsWorkspace != null && _forensicsWorkspace.CurrentReport == null && !_showcaseServiceMode)
                {
                    int autoPid = 0;
                    string autoName = "";
                    string autoPath = "";
                    if (_lastSnapshot != null && _lastSnapshot.ActiveConnections != null)
                    {
                        for (int i = 0; i < _lastSnapshot.ActiveConnections.Count; i++)
                        {
                            ConnectionRecord c = _lastSnapshot.ActiveConnections[i];
                            if (c == null || string.IsNullOrEmpty(c.ProcessDisplay)) continue;
                            autoPid = c.ProcessId;
                            autoName = c.ProcessDisplay;
                            autoPath = c.ProcessPath ?? "";
                            if (c.CountryCode != "LAN" && c.CountryCode != "LO") break;
                        }
                    }
                    if (string.IsNullOrEmpty(autoName) && _lastSnapshot != null && _lastSnapshot.RecentBlockedEvents != null)
                    {
                        for (int i = 0; i < _lastSnapshot.RecentBlockedEvents.Count; i++)
                        {
                            FirewallEventRecord b = _lastSnapshot.RecentBlockedEvents[i];
                            if (b == null || string.IsNullOrEmpty(b.ProcessDisplay) || b.ProcessDisplay.StartsWith("Quick Block", StringComparison.OrdinalIgnoreCase)) continue;
                            autoPid = b.ProcessId;
                            autoName = b.ProcessDisplay;
                            autoPath = b.ProcessPath ?? "";
                            break;
                        }
                    }
                    if (!string.IsNullOrEmpty(autoName))
                    {
                        InvestigateProcessAndOpenForensics(autoPid, autoName, autoPath);
                        return;
                    }
                }
                SelectTab(5);
                SwitchTrafficAnalysisSubView(0, false);
                return;
            }
            if (key == "forensics_tracker")
            {
                SelectTab(5);
                SwitchTrafficAnalysisSubView(2, false);
                return;
            }
            if (key == "worldmap")
            {
                SelectTab(5);
                SwitchTrafficAnalysisSubView(3, false);
                if (_forensicHeatmapsWorkspace != null) _forensicHeatmapsWorkspace.SelectHeatmapMode(0);
                return;
            }
            if (key == "heatmap_calendar")
            {
                SelectTab(5);
                SwitchTrafficAnalysisSubView(3, false);
                if (_forensicHeatmapsWorkspace != null) _forensicHeatmapsWorkspace.SelectHeatmapMode(1);
                return;
            }
            if (key == "threat_vault_baseline")
            {
                SelectTab(12);
                if (_threatVaultWorkspace != null) _threatVaultWorkspace.SwitchSubPage(0);
                return;
            }
            if (key == "sandbox")
            {
                SelectTab(12);
                if (_threatVaultWorkspace != null) _threatVaultWorkspace.SwitchSubPage(4);
                return;
            }
            SelectTab(0);
        }

        private void OpenDomainInfraLookupFromDashboard()
        {
            string dom = "";
            string ip = "";
            string cc = "";
            if (_lastSnapshot != null && _lastSnapshot.ActiveConnections != null)
            {
                for (int i = 0; i < _lastSnapshot.ActiveConnections.Count; i++)
                {
                    ConnectionRecord c = _lastSnapshot.ActiveConnections[i];
                    if (c == null || c.CountryCode == "LAN" || c.CountryCode == "LO") continue;
                    dom = (c.Domain != null && c.Domain != "—") ? c.Domain : "";
                    ip = c.RemoteIp ?? "";
                    cc = c.CountryCode ?? "";
                    if (!string.IsNullOrEmpty(dom) || !string.IsNullOrEmpty(ip)) break;
                }
            }
            DomainInfrastructureWindow win = new DomainInfrastructureWindow(this, dom, ip, cc);
            win.Show();
        }

        private void RequestExecutiveDashboardTelemetryQuery(DateTime startUtc, DateTime endUtc, string windowLabel)
        {
            if (_executiveDashboardShowcaseLocked || _showcaseServiceMode || _executiveDashboardWorkspace == null) return;
            _lastExecutiveDashboardAutoSyncUtc = DateTime.UtcNow;
            int reqSeq = System.Threading.Interlocked.Increment(ref _execDashQuerySeq);

            bool isLiveMode = string.Equals(_executiveDashboardWorkspace.ActiveTimeframePreset, "live", StringComparison.OrdinalIgnoreCase);
            DateTime effStart = isLiveMode ? DateTime.UtcNow.AddHours(-24) : startUtc.ToUniversalTime();
            string startIso = effStart.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
            string endIso = endUtc.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);

            _executiveDashboardWorkspace.ApplyTelemetryData(_lastSnapshot, null, null, null);

            if (IsLicenseTierAllowedInUi(2))
            {
                SendBackendCommandAsync(
                    new IpcRequest
                    {
                        Command = "QUERY_FORENSIC_TRANSFERS",
                        StartIso = startIso,
                        EndIso = endIso,
                        Key = "",
                        ServiceFilter = "ALL",
                        Minutes = 1500
                    },
                    delegate(IpcResponse r)
                    {
                        if (_forceExit || _executiveDashboardShowcaseLocked || _executiveDashboardWorkspace == null) return;
                        if (reqSeq != System.Threading.Interlocked.CompareExchange(ref _execDashQuerySeq, 0, 0)) return;
                        if (r != null && r.Ok && r.ForensicTransferReport != null)
                        {
                            _executiveDashboardWorkspace.ApplyTelemetryData(_lastSnapshot, r.ForensicTransferReport, null, null);
                        }
                    });

                if (!isLiveMode)
                {
                    SendBackendCommandAsync(
                        new IpcRequest
                        {
                            Command = "QUERY_FORENSIC_HEATMAPS",
                            StartIso = startIso,
                            EndIso = endIso,
                            Key = "",
                            BoolFlag = UserDisplaySettings.Current.UseLocalTimezone
                        },
                        delegate(IpcResponse r)
                        {
                            if (_forceExit || _executiveDashboardShowcaseLocked || _executiveDashboardWorkspace == null) return;
                            if (reqSeq != System.Threading.Interlocked.CompareExchange(ref _execDashQuerySeq, 0, 0)) return;
                            if (r != null && r.Ok && r.ForensicHeatmapReport != null)
                            {
                                _executiveDashboardWorkspace.ApplyTelemetryData(_lastSnapshot, null, r.ForensicHeatmapReport, null);
                            }
                        });
                }
            }

            if (IsLicenseTierAllowedInUi(3))
            {
                RequestRefreshThreatVaultOverview();
            }
        }

        public void InjectExecutiveDashboardShowcaseData(
            TelemetrySnapshot snap,
            ForensicTransferQueryReport transfers,
            ForensicHeatmapReport heatmap,
            ThreatVaultOverviewReport vault,
            bool lockShowcase)
        {
            _executiveDashboardShowcaseLocked = lockShowcase;
            if (_executiveDashboardWorkspace != null)
            {
                _executiveDashboardWorkspace.ApplyTelemetryData(snap ?? _lastSnapshot, transfers, heatmap, vault);
            }
        }

        public void RequestRefreshThreatVaultOverview()
        {
            if (System.Threading.Interlocked.Exchange(ref _threatVaultRefreshInFlight, 1) == 1) return;
            _lastThreatVaultRefreshUtc = DateTime.UtcNow;

            SendBackendCommandAsync(new IpcRequest { Command = "GET_THREAT_VAULT_OVERVIEW" }, delegate(IpcResponse r)
            {
                System.Threading.Interlocked.Exchange(ref _threatVaultRefreshInFlight, 0);
                if (r != null && r.Ok && r.ThreatVaultReport != null)
                {
                    if (_threatVaultWorkspace != null)
                    {
                        _threatVaultWorkspace.ApplyOverviewReport(r.ThreatVaultReport);
                    }
                    if (_executiveDashboardWorkspace != null && !_executiveDashboardShowcaseLocked)
                    {
                        _executiveDashboardWorkspace.ApplyTelemetryData(_lastSnapshot, null, null, r.ThreatVaultReport);
                    }
                    if (_settingsWorkspace != null && r.ThreatVaultReport.Settings != null)
                    {
                        _settingsWorkspace.ApplyThreatVaultSettings(
                            r.ThreatVaultReport.Settings,
                            r.ThreatVaultReport.FileSystemAudit4663Status,
                            r.ThreatVaultReport.FileSystemAudit4663Enabled);
                    }
                }
            });
        }

        private void RequestSaveThreatVaultSettings(ThreatVaultSettingsConfig cfg)
        {
            if (cfg == null) return;
            System.Web.Script.Serialization.JavaScriptSerializer ser = new System.Web.Script.Serialization.JavaScriptSerializer();
            string payload = ser.Serialize(cfg);

            SendMutatingCommandWithAdminPrompt(
                "Save Threat Vault, System/Boot Baseline, Multi-Profile Trip Wires, Decoy Port Sandbox & Report Approval Settings",
                new IpcRequest
                {
                    Command = "SAVE_THREAT_VAULT_CONFIG",
                    Value = payload
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.ThreatVaultReport != null)
                    {
                        if (_threatVaultWorkspace != null) _threatVaultWorkspace.ApplyOverviewReport(r.ThreatVaultReport);
                        if (_settingsWorkspace != null && r.ThreatVaultReport.Settings != null)
                            _settingsWorkspace.ApplyThreatVaultSettings(
                                r.ThreatVaultReport.Settings,
                                r.ThreatVaultReport.FileSystemAudit4663Status,
                                r.ThreatVaultReport.FileSystemAudit4663Enabled);
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void RequestRebuildSystemBaseline()
        {
            SetFooterNotice("Rebuilding and PQC-sealing System, Persistence & Bootsector Baseline...");
            SendMutatingCommandWithAdminPrompt(
                "Rebuild & PQC-Seal System, Persistence & Bootsector Baseline",
                new IpcRequest { Command = "REBUILD_SYSTEM_BASELINE" },
                delegate(IpcResponse r)
                {
                    if (r != null && r.ThreatVaultReport != null && _threatVaultWorkspace != null)
                    {
                        _threatVaultWorkspace.ApplyOverviewReport(r.ThreatVaultReport);
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void RequestRegenerateTripwire(string slotIdOrAll)
        {
            SendMutatingCommandWithAdminPrompt(
                "Regenerate Trip Wire Decoy Files (" + (string.IsNullOrEmpty(slotIdOrAll) ? "ALL" : slotIdOrAll) + ")",
                new IpcRequest
                {
                    Command = "REGENERATE_TRIPWIRE_FILE",
                    Key = string.IsNullOrEmpty(slotIdOrAll) ? "ALL" : slotIdOrAll
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.ThreatVaultReport != null && _threatVaultWorkspace != null)
                    {
                        _threatVaultWorkspace.ApplyOverviewReport(r.ThreatVaultReport);
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void RequestQuarantineFileToVault(string filePath)
        {
            if (string.IsNullOrEmpty(filePath)) return;
            SendMutatingCommandWithAdminPrompt(
                "Password-Encrypt & Quarantine Artifact into Threat Vault: " + System.IO.Path.GetFileName(filePath),
                new IpcRequest
                {
                    Command = "QUARANTINE_FILE_TO_VAULT",
                    Key = filePath
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.ThreatVaultReport != null && _threatVaultWorkspace != null)
                    {
                        _threatVaultWorkspace.ApplyOverviewReport(r.ThreatVaultReport);
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void RequestRevealSpecimenPassword(string specimenId, Action<string> onPasswordReady)
        {
            if (string.IsNullOrEmpty(specimenId)) return;
            SendMutatingCommandWithAdminPrompt(
                "Reveal Unique PQC-Database Decryption Password for " + specimenId,
                new IpcRequest
                {
                    Command = "REVEAL_VAULT_SPECIMEN_PASSWORD",
                    Key = specimenId
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.Ok && !string.IsNullOrEmpty(r.ExtraMeta))
                    {
                        if (onPasswordReady != null) onPasswordReady(r.ExtraMeta);
                        SetFooterNotice(r.Message ?? "Unique specimen password retrieved from PQC Vault.");
                    }
                    else if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void RequestExportEncryptedSpecimen(string specimenId, string destFolder)
        {
            SendMutatingCommandWithAdminPrompt(
                "Export Password-Encrypted Specimen Package: " + specimenId,
                new IpcRequest
                {
                    Command = "EXPORT_VAULT_SPECIMEN",
                    Key = specimenId,
                    Value = destFolder
                },
                delegate(IpcResponse r)
                {
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void RequestDeleteVaultSpecimen(string specimenIdOrAll)
        {
            SendMutatingCommandWithAdminPrompt(
                "Zero-Wipe & Delete Malware Vault Specimen (" + specimenIdOrAll + ")",
                new IpcRequest
                {
                    Command = "DELETE_VAULT_SPECIMEN",
                    Key = specimenIdOrAll
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.ThreatVaultReport != null && _threatVaultWorkspace != null)
                    {
                        _threatVaultWorkspace.ApplyOverviewReport(r.ThreatVaultReport);
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void RequestArchiveVaultPqcBundle(string specimenIdOrAll, string destFolder, bool purgeLocal)
        {
            SendMutatingCommandWithAdminPrompt(
                "Archive Malware Vault to PQC Encrypted Remote Bundle (" + specimenIdOrAll + ")",
                new IpcRequest
                {
                    Command = "ARCHIVE_VAULT_PQC_BUNDLE",
                    Key = specimenIdOrAll,
                    Value = destFolder,
                    BoolFlag = purgeLocal
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.ThreatVaultReport != null && _threatVaultWorkspace != null)
                    {
                        _threatVaultWorkspace.ApplyOverviewReport(r.ThreatVaultReport);
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void RequestRestoreVaultPqcBundle(string archiveFilePath, string optionalPassphrase)
        {
            SendMutatingCommandWithAdminPrompt(
                "Restore Malware Vault & WhitePapers from PQC Archive: " + System.IO.Path.GetFileName(archiveFilePath),
                new IpcRequest
                {
                    Command = "RESTORE_VAULT_PQC_BUNDLE",
                    Key = archiveFilePath,
                    Value = optionalPassphrase ?? ""
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.ThreatVaultReport != null && _threatVaultWorkspace != null)
                    {
                        _threatVaultWorkspace.ApplyOverviewReport(r.ThreatVaultReport);
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void RequestFrozenProcessAction(int pid, bool terminateInsteadOfResume)
        {
            if (pid <= 4) return;
            string cmd = terminateInsteadOfResume ? "TERMINATE_FROZEN_PROCESS" : "RESUME_FROZEN_PROCESS";
            string label = terminateInsteadOfResume
                ? ("Terminate Frozen Culprit Process (PID " + pid + ")")
                : ("Resume Frozen Process via NtResumeProcess (PID " + pid + ")");

            SendMutatingCommandWithAdminPrompt(
                label,
                new IpcRequest
                {
                    Command = cmd,
                    Key = pid.ToString(System.Globalization.CultureInfo.InvariantCulture)
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.ThreatVaultReport != null && _threatVaultWorkspace != null)
                    {
                        _threatVaultWorkspace.ApplyOverviewReport(r.ThreatVaultReport);
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void RequestEnableEvent4663Audit()
        {
            SendMutatingCommandWithAdminPrompt(
                "Enable Windows Security Event 4663 (File System Object Access) Auditing for Multi-Profile Trip Wire Read Detection",
                new IpcRequest { Command = "ENABLE_EVENT_4663_AUDIT" },
                delegate(IpcResponse r)
                {
                    if (r != null && r.ThreatVaultReport != null)
                    {
                        if (_threatVaultWorkspace != null) _threatVaultWorkspace.ApplyOverviewReport(r.ThreatVaultReport);
                        if (_settingsWorkspace != null && r.ThreatVaultReport.Settings != null)
                            _settingsWorkspace.ApplyThreatVaultSettings(
                                r.ThreatVaultReport.Settings,
                                r.ThreatVaultReport.FileSystemAudit4663Status,
                                r.ThreatVaultReport.FileSystemAudit4663Enabled);
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void RequestExportWhitePaperMarkdown(string reportId, string destFolder)
        {
            SendBackendCommandAsync(
                new IpcRequest
                {
                    Command = "EXPORT_WHITEPAPER_REPORT",
                    Key = reportId,
                    Value = destFolder
                },
                delegate(IpcResponse r)
                {
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                });
        }

        // --- TAB 11: MULTI-AGENT DEFENSIVE FORENSICS LLM WORKSPACE ---
        private Grid BuildLlmPanel()
        {
            _llmWorkspace = new LlmWorkspaceControl(
                this,
                _baseDir,
                RequestSetLlmMode,
                RequestTargetedLlmInvestigation,
                RequestOverrideLlmDecision,
                delegate { RequestRefreshLlmOverview(null); },
                InvestigateProcessAndOpenForensics,
                SetFooterNotice);
            _llmWorkspace.SetBatchDecisionOverrideHandler(RequestBatchOverrideLlmDecisions);
            if (_llmWorkspace.DiscoveryMapWorkspace != null)
            {
                _llmWorkspace.DiscoveryMapWorkspace.SetNetworkPolicyActionHandler(HandleForensicsMapBlockOrAllow);
            }
            _llmWorkspace.ConfigureAiAvatarToggleHandler(delegate(bool enabled)
            {
                SetAiAvatarEnabled(enabled, true);
            });
            _llmWorkspace.SetAiAvatarChecked(_isAiAvatarEnabled && IsLicenseTierAllowedInUi(3) && IsLlmActivatedNow(), false);
            return _llmWorkspace;
        }

        public void SelectAiAvatarPreset(string presetKey)
        {
            SelectAiAvatarPreset(presetKey, false);
        }

        public void SelectAiAvatarPreset(string presetKey, bool persistPreference)
        {
            if (_liveAiAvatarDock != null)
            {
                _liveAiAvatarDock.SelectAvatarPreset(presetKey, persistPreference);
            }
        }

        public void SeedAiAvatarShowcaseForVerifyUi(string modelBadgeText)
        {
            if (_liveAiAvatarDock != null)
            {
                if (!string.IsNullOrWhiteSpace(modelBadgeText))
                {
                    _liveAiAvatarDock.UpdateModelBadge(modelBadgeText);
                }
                _liveAiAvatarDock.SeedShowcaseSampleTranscriptForVerifyUi();
            }
        }

        public void SetAiAvatarEnabled(bool enabled)
        {
            SetAiAvatarEnabled(enabled, false);
        }

        public void SetAiAvatarEnabled(bool enabled, bool persistPreference)
        {
            bool effective = enabled && IsLicenseTierAllowedInUi(3) && IsLlmActivatedNow();
            _isAiAvatarEnabled = effective;
            if (persistPreference)
            {
                UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                {
                    s.EnableAiAvatar = effective;
                }, false);
            }
            if (_llmWorkspace != null && _llmWorkspace.IsAiAvatarChecked != effective)
            {
                _llmWorkspace.SetAiAvatarChecked(effective, false);
            }
            SyncAiAvatarDockVisibility();
        }

        private void SyncAiAvatarDockVisibility()
        {
            if (_liveAiAvatarDock == null) return;
            bool show = !_isBannerMode &&
                        !_isFullLicenseLocked &&
                        _isAiAvatarEnabled &&
                        IsLicenseTierAllowedInUi(3) &&
                        IsLlmActivatedNow();
            _liveAiAvatarDock.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
            if (_llmWorkspace != null)
            {
                bool chk = _isAiAvatarEnabled && IsLicenseTierAllowedInUi(3) && IsLlmActivatedNow();
                if (_llmWorkspace.IsAiAvatarChecked != chk)
                {
                    _llmWorkspace.SetAiAvatarChecked(chk, false);
                }
            }
        }

        private void DispatchAiAvatarOperatorQuery(string operatorQuestion)
        {
            if (string.IsNullOrWhiteSpace(operatorQuestion)) return;
            if (!IsLicenseTierAllowedInUi(3) || !IsLlmActivatedNow())
            {
                if (_liveAiAvatarDock != null)
                {
                    _liveAiAvatarDock.AppendAssistantReply("Enable 'Activate LLM' in Settings first to run live AI forensic queries.");
                }
                return;
            }

            SetFooterNotice("Dispatching live query to Defensive Forensics Director...");
            SendBackendCommandAsync(
                new IpcRequest
                {
                    Command = "LLM_ANALYZE_TARGET",
                    Minutes = 0,
                    Key = "",
                    DstFilter = "",
                    DomainFilter = "",
                    Extra = operatorQuestion,
                    BoolFlag = false
                },
                delegate(IpcResponse r)
                {
                    if (_forceExit) return;
                    if (r == null || !r.Ok)
                    {
                        string errMsg = (r != null && !string.IsNullOrWhiteSpace(r.Message))
                            ? r.Message
                            : "Unable to dispatch query to WinSecurePCService.";
                        if (_liveAiAvatarDock != null) _liveAiAvatarDock.AppendAssistantReply(errMsg);
                        SetFooterNotice(errMsg);
                        return;
                    }

                    System.Threading.ThreadPool.QueueUserWorkItem(delegate
                    {
                        LlmOverviewReport completedRep = null;
                        for (int poll = 0; poll < 30; poll++)
                        {
                            if (_forceExit) return;
                            System.Threading.Thread.Sleep(poll == 0 ? 600 : 1200);
                            IpcResponse ov = SendPriorityBackendCommandOffLock(new IpcRequest { Command = "GET_LLM_OVERVIEW" }, 3500);
                            if (ov != null && ov.Ok && ov.LlmReport != null)
                            {
                                completedRep = ov.LlmReport;
                                if (ov.LlmReport.Status == null || !ov.LlmReport.Status.SweepInProgress)
                                {
                                    break;
                                }
                            }
                        }

                        Dispatcher.BeginInvoke(new Action(delegate
                        {
                            if (_forceExit) return;
                            if (completedRep != null)
                            {
                                if (_llmWorkspace != null) _llmWorkspace.ApplyOverviewReport(completedRep);
                                string reply = !string.IsNullOrWhiteSpace(completedRep.LastErrorDetail)
                                    ? completedRep.LastErrorDetail
                                    : (!string.IsNullOrWhiteSpace(completedRep.ExecutiveSummary)
                                        ? completedRep.ExecutiveSummary
                                        : "Forensic sweep complete.");
                                if (_liveAiAvatarDock != null) _liveAiAvatarDock.AppendAssistantReply(reply);
                                SetFooterNotice("AI Analyst completed live forensic triage.");
                            }
                            else if (_liveAiAvatarDock != null)
                            {
                                _liveAiAvatarDock.AppendAssistantReply("Sweep still running in background — open LLM -> Director & Sub-Agents to view progress.");
                            }
                        }));
                    });
                });
        }

        private void HandleForensicsMapBlockOrAllow(string targetDomainOrIp, bool shouldBlock, Action onAppliedUiFeedback)
        {
            if (string.IsNullOrWhiteSpace(targetDomainOrIp)) return;
            string cleanTarget = targetDomainOrIp.Trim();

            if (shouldBlock)
            {
                SendMutatingCommandWithAdminPrompt(
                    "Block Forensics Map Website / Endpoint: " + cleanTarget,
                    new IpcRequest
                    {
                        Command = "ADD_QUICK_BLOCK",
                        Value = cleanTarget,
                        Minutes = 0
                    },
                    delegate(IpcResponse r)
                    {
                        if (r != null && r.Snapshot != null) _lastSnapshot = r.Snapshot;
                        ApplySnapshotToUi();
                        if (r != null && r.Ok)
                        {
                            if (onAppliedUiFeedback != null) onAppliedUiFeedback();
                            if (r.NeedsElevation)
                            {
                                System.Net.IPAddress ipCheck;
                                if (System.Net.IPAddress.TryParse(cleanTarget, out ipCheck))
                                {
                                    RunElevatedFirewallHelperAsync("block", cleanTarget, "", "ForensicsMap");
                                }
                            }
                            SetFooterNotice(!string.IsNullOrEmpty(r.Message) ? r.Message : ("Blocked website/endpoint: " + cleanTarget));
                        }
                        else if (r != null && !string.IsNullOrEmpty(r.Message))
                        {
                            SetFooterNotice(r.Message);
                        }
                    },
                    null);
            }
            else
            {
                System.Net.IPAddress parsedIp;
                string allowKind = System.Net.IPAddress.TryParse(cleanTarget, out parsedIp) ? "Ip" : "Domain";
                SendMutatingCommandWithAdminPrompt(
                    "Allow Forensics Map Website / Endpoint: " + cleanTarget,
                    new IpcRequest
                    {
                        Command = "ADD_ALLOW",
                        Key = allowKind,
                        Value = cleanTarget,
                        Minutes = 0,
                        Extra = "Allowed from Forensics Map"
                    },
                    delegate(IpcResponse r)
                    {
                        if (r != null && r.Snapshot != null) _lastSnapshot = r.Snapshot;
                        ApplySnapshotToUi();
                        if (r != null && r.Ok)
                        {
                            if (onAppliedUiFeedback != null) onAppliedUiFeedback();
                            if (r.NeedsElevation && !string.IsNullOrEmpty(r.ExtraMeta))
                            {
                                RunElevatedFirewallHelperAsync("allow", r.ExtraMeta, "", "ForensicsMap");
                            }
                            SetFooterNotice(!string.IsNullOrEmpty(r.Message) ? r.Message : ("Allowed website/endpoint: " + cleanTarget));
                        }
                        else if (r != null && !string.IsNullOrEmpty(r.Message))
                        {
                            SetFooterNotice(r.Message);
                        }
                    },
                    null);
            }
        }

        private bool IsLlmActivatedNow()
        {
            return IsLicenseTierAllowedInUi(3) &&
                   _lastSnapshot != null &&
                   _lastSnapshot.LlmStatus != null &&
                   _lastSnapshot.LlmStatus.ActivateLlm;
        }

        private LlmDefenseEngine EnsureLocalLlmRollingFallback()
        {
            if (_localLlmFallback == null)
            {
                _localLlmFallback = new LlmDefenseEngine(_baseDir, null, null, null);
                _localLlmFallback.ExternalSnapshotProvider = delegate { return _lastSnapshot; };
            }
            return _localLlmFallback;
        }

        private IpcResponse TryHandleLocalV16RollingUpgradeCommand(IpcRequest req)
        {
            if (req == null) return null;
            if (req.Command == "VERIFY_BINARY_TRUST")
            {
                BinaryTrustVerdict bt = BinaryTrustVerifier.VerifyFile(req.Value, req.BoolFlag);
                return new IpcResponse
                {
                    Ok = bt != null && bt.FileExists,
                    BinaryTrustReport = bt,
                    Message = bt != null ? bt.SummaryLine : "Verification unavailable"
                };
            }

            if (req.Command != "GET_LLM_OVERVIEW" &&
                req.Command != "SAVE_LLM_SETTINGS" &&
                req.Command != "TEST_LLM_CONNECTION" &&
                req.Command != "LLM_SET_MODE" &&
                req.Command != "LLM_ANALYZE_TARGET" &&
                req.Command != "LLM_OVERRIDE_DECISION" &&
                req.Command != "EVALUATE_LOGIC_GATES" &&
                req.Command != "PROVISION_OFFICIAL_GGUF_MODELS")
            {
                return null;
            }

            LlmDefenseEngine fbLlm = EnsureLocalLlmRollingFallback();
            System.Web.Script.Serialization.JavaScriptSerializer ser = new System.Web.Script.Serialization.JavaScriptSerializer();

            if (req.Command == "EVALUATE_LOGIC_GATES")
            {
                fbLlm.EvaluateLogicGatesNow();
                return new IpcResponse { Ok = true, LlmReport = fbLlm.GetOverviewReport() };
            }
            if (req.Command == "PROVISION_OFFICIAL_GGUF_MODELS")
            {
                string ts = (req.Key ?? "").ToUpperInvariant();
                bool w4 = ts.IndexOf("4B", StringComparison.Ordinal) >= 0 || ts.IndexOf("3B", StringComparison.Ordinal) >= 0;
                bool w8 = ts.IndexOf("8B", StringComparison.Ordinal) >= 0 || ts.IndexOf("9B", StringComparison.Ordinal) >= 0;
                string pMsg;
                bool pOk = fbLlm.BeginProvisionOfficialGgufModels(w4, w8, req.BoolFlag, out pMsg);
                return new IpcResponse { Ok = pOk, Message = pMsg, LlmReport = fbLlm.GetOverviewReport() };
            }

            if (req.Command == "GET_LLM_OVERVIEW")
            {
                return new IpcResponse
                {
                    Ok = true,
                    LlmReport = fbLlm.GetOverviewReport()
                };
            }
            if (req.Command == "SAVE_LLM_SETTINGS")
            {
                LlmSettingsConfig incoming = !string.IsNullOrEmpty(req.Value)
                    ? ser.Deserialize<LlmSettingsConfig>(req.Value)
                    : new LlmSettingsConfig();
                string msg;
                bool ok = fbLlm.SaveSettings(incoming, out msg);
                if (_lastSnapshot != null) _lastSnapshot.LlmStatus = fbLlm.GetStatusSummary();
                return new IpcResponse
                {
                    Ok = ok,
                    Message = msg,
                    LlmReport = fbLlm.GetOverviewReport(),
                    Snapshot = _lastSnapshot
                };
            }
            if (req.Command == "TEST_LLM_CONNECTION")
            {
                LlmSettingsConfig testCfg = !string.IsNullOrEmpty(req.Value)
                    ? ser.Deserialize<LlmSettingsConfig>(req.Value)
                    : null;
                string msg;
                bool ok = fbLlm.TestConnection(testCfg, out msg);
                return new IpcResponse
                {
                    Ok = ok,
                    Message = msg,
                    LlmReport = fbLlm.GetOverviewReport()
                };
            }
            if (req.Command == "LLM_SET_MODE")
            {
                string msg;
                bool ok = fbLlm.SetOperatingMode(req.Key, out msg);
                if (_lastSnapshot != null) _lastSnapshot.LlmStatus = fbLlm.GetStatusSummary();
                return new IpcResponse
                {
                    Ok = ok,
                    Message = msg,
                    LlmReport = fbLlm.GetOverviewReport(),
                    Snapshot = _lastSnapshot
                };
            }
            if (req.Command == "LLM_ANALYZE_TARGET")
            {
                string msg;
                bool ok = fbLlm.RequestTargetedInvestigation(
                    req.Minutes,
                    req.Key,
                    req.DstFilter,
                    req.DomainFilter,
                    req.Extra,
                    req.BoolFlag,
                    out msg);
                if (_lastSnapshot != null) _lastSnapshot.LlmStatus = fbLlm.GetStatusSummary();
                return new IpcResponse
                {
                    Ok = ok,
                    Message = msg,
                    LlmReport = fbLlm.GetOverviewReport(),
                    Snapshot = _lastSnapshot
                };
            }
            if (req.Command == "LLM_OVERRIDE_DECISION")
            {
                string msg;
                bool ok = fbLlm.ApplyUserOverride(req.Key, req.Value, out msg);
                if (_lastSnapshot != null) _lastSnapshot.LlmStatus = fbLlm.GetStatusSummary();
                return new IpcResponse
                {
                    Ok = ok,
                    Message = msg,
                    LlmReport = fbLlm.GetOverviewReport(),
                    Snapshot = _lastSnapshot
                };
            }
            return null;
        }

        public void RequestRefreshLlmOverview(Action<LlmOverviewReport> afterLoaded)
        {
            _lastLlmOverviewRefreshUtc = DateTime.UtcNow;
            SendBackendCommandAsync(
                new IpcRequest { Command = "GET_LLM_OVERVIEW" },
                delegate(IpcResponse r)
                {
                    if (_forceExit) return;
                    if (r != null && r.Ok && r.LlmReport != null)
                    {
                        if (_llmWorkspace != null)
                        {
                            _llmWorkspace.ApplyOverviewReport(r.LlmReport);
                        }
                        if (_settingsWorkspace != null && r.LlmReport.Settings != null)
                        {
                            _settingsWorkspace.ApplyLlmSettings(r.LlmReport.Settings, r.LlmReport.Status);
                            if (r.LlmReport.ModelProvisionStatus != null)
                            {
                                _settingsWorkspace.UpdateOfficialModelProvisionVisual(r.LlmReport.ModelProvisionStatus);
                            }
                            if (r.LlmReport.LogicGateReport != null)
                            {
                                _settingsWorkspace.UpdateLogicGatesVisual(r.LlmReport.LogicGateReport);
                            }
                        }
                        if (_lastSnapshot != null && r.LlmReport.Status != null)
                        {
                            _lastSnapshot.LlmStatus = r.LlmReport.Status;
                            SyncLlmDashboardVisibilityAndControls(_lastSnapshot.LlmStatus);
                        }
                        if (afterLoaded != null) afterLoaded(r.LlmReport);
                    }
                });
        }

        private void RequestSaveLlmSettings(LlmSettingsConfig cfg)
        {
            if (cfg == null) return;
            System.Web.Script.Serialization.JavaScriptSerializer ser = new System.Web.Script.Serialization.JavaScriptSerializer();
            string serialized = ser.Serialize(cfg);

            SendMutatingCommandWithAdminPrompt(
                cfg.ActivateLlm
                    ? "Save & Activate Multi-Agent LLM Defense Settings"
                    : "Save & Deactivate LLM Defense Settings",
                new IpcRequest
                {
                    Command = "SAVE_LLM_SETTINGS",
                    Value = serialized
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.LlmReport != null)
                    {
                        if (_settingsWorkspace != null && r.LlmReport.Settings != null)
                        {
                            _settingsWorkspace.ApplyLlmSettings(r.LlmReport.Settings, r.LlmReport.Status);
                            if (r.LlmReport.ModelProvisionStatus != null)
                            {
                                _settingsWorkspace.UpdateOfficialModelProvisionVisual(r.LlmReport.ModelProvisionStatus);
                                string pState = (r.LlmReport.ModelProvisionStatus.State ?? "").ToUpperInvariant();
                                if (pState == "DOWNLOADING" || pState == "VERIFYING")
                                {
                                    EnsureLlamaInstallProgressPoller();
                                }
                            }
                            if (r.LlmReport.LogicGateReport != null)
                            {
                                _settingsWorkspace.UpdateLogicGatesVisual(r.LlmReport.LogicGateReport);
                            }
                        }
                        if (_llmWorkspace != null)
                        {
                            _llmWorkspace.ApplyOverviewReport(r.LlmReport);
                        }
                    }
                    if (r != null && r.Snapshot != null)
                    {
                        _lastSnapshot = r.Snapshot;
                        ApplySnapshotToUi();
                    }
                    else if (r != null && r.LlmReport != null && r.LlmReport.Status != null && _lastSnapshot != null)
                    {
                        _lastSnapshot.LlmStatus = r.LlmReport.Status;
                        ApplySnapshotToUi();
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                    if (_settingsWorkspace != null && _activeTabIndex == 10)
                    {
                        RequestLoadSoftwareLogStream(_settingsWorkspace.SelectedStreamFile);
                    }
                },
                null);
        }

        private void RequestTestLlmConnection(LlmSettingsConfig candidateCfg)
        {
            if (candidateCfg == null) return;
            SetFooterNotice("Testing LLM connection (" +
                (string.Equals(candidateCfg.ConnectionType, "Cloud", StringComparison.OrdinalIgnoreCase)
                    ? (candidateCfg.CloudProvider + " · " + candidateCfg.CloudModelName)
                    : (candidateCfg.LocalBaseUrl + ":" + candidateCfg.LocalPort + " · " + candidateCfg.LocalModelName)) +
                ")...");

            System.Web.Script.Serialization.JavaScriptSerializer ser = new System.Web.Script.Serialization.JavaScriptSerializer();
            string payload = ser.Serialize(candidateCfg);

            SendBackendCommandAsync(
                new IpcRequest
                {
                    Command = "TEST_LLM_CONNECTION",
                    Value = payload
                },
                delegate(IpcResponse r)
                {
                    if (_forceExit) return;
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                    else
                    {
                        SetFooterNotice("LLM connection test failed to receive a response.");
                    }
                    if (_settingsWorkspace != null && _activeTabIndex == 10)
                    {
                        RequestLoadSoftwareLogStream(_settingsWorkspace.SelectedStreamFile);
                        RequestRefreshCommsAndAlertsStatus();
                    }
                });
        }

        private void RequestRefreshCommsAndAlertsStatus()
        {
            SendBackendCommandAsync(
                new IpcRequest { Command = "GET_COMMS_AND_ALERTS_STATUS" },
                delegate(IpcResponse r)
                {
                    if (_forceExit) return;
                    if (r != null && r.CommsStatus != null && _settingsWorkspace != null)
                    {
                        if (!_settingsWorkspace.IsCommsConfigInitialized)
                        {
                            _settingsWorkspace.ApplyCommsAndAlertsStatus(r.CommsStatus);
                        }
                        else
                        {
                            _settingsWorkspace.ApplyCommsRuntimeStatusOnly(r.CommsStatus);
                        }
                        bool llamaBusy = r.CommsStatus.EmbeddedLlmStatus != null &&
                            string.Equals(r.CommsStatus.EmbeddedLlmStatus.InstallState, "INSTALLING", StringComparison.OrdinalIgnoreCase);
                        string dlState = r.CommsStatus.OfficialModelStatus != null ? (r.CommsStatus.OfficialModelStatus.State ?? "").ToUpperInvariant() : "";
                        bool modelBusy = dlState == "DOWNLOADING" || dlState == "VERIFYING";
                        if (llamaBusy || modelBusy)
                        {
                            EnsureLlamaInstallProgressPoller();
                        }
                    }
                });
        }

        private System.Windows.Threading.DispatcherTimer _llamaInstallPollTimer;

        private void EnsureLlamaInstallProgressPoller()
        {
            if (_llamaInstallPollTimer != null && _llamaInstallPollTimer.IsEnabled) return;
            if (_llamaInstallPollTimer == null)
            {
                _llamaInstallPollTimer = new System.Windows.Threading.DispatcherTimer();
                _llamaInstallPollTimer.Interval = TimeSpan.FromMilliseconds(1200);
                _llamaInstallPollTimer.Tick += delegate
                {
                    if (_forceExit)
                    {
                        _llamaInstallPollTimer.Stop();
                        return;
                    }
                    SendBackendCommandAsync(
                        new IpcRequest { Command = "GET_COMMS_AND_ALERTS_STATUS" },
                        delegate(IpcResponse pr)
                        {
                            if (_forceExit || pr == null || pr.CommsStatus == null) return;
                            if (_settingsWorkspace != null)
                            {
                                _settingsWorkspace.ApplyCommsRuntimeStatusOnly(pr.CommsStatus);
                            }
                            GgufModelRuntimeStatus st = pr.CommsStatus.EmbeddedLlmStatus;
                            OfficialGgufProvisionStatus mst = pr.CommsStatus.OfficialModelStatus;
                            bool llamaStillBusy = st != null && string.Equals(st.InstallState, "INSTALLING", StringComparison.OrdinalIgnoreCase);
                            string mState = mst != null ? (mst.State ?? "").ToUpperInvariant() : "";
                            bool modelStillBusy = mState == "DOWNLOADING" || mState == "VERIFYING";
                            if (!llamaStillBusy && !modelStillBusy)
                            {
                                if (_llamaInstallPollTimer != null) _llamaInstallPollTimer.Stop();
                                if (mst != null && !string.IsNullOrEmpty(mst.DetailMessage) && mState != "IDLE")
                                {
                                    SetFooterNotice(mst.DetailMessage);
                                }
                                else if (st != null && !string.IsNullOrEmpty(st.InstallDetail))
                                {
                                    SetFooterNotice(st.InstallDetail);
                                }
                                RequestRefreshLlmOverview(null);
                            }
                        });
                };
            }
            _llamaInstallPollTimer.Start();
        }

        private void RequestProvisionOfficialGgufModels(bool want3B4B, bool want8B9B, bool overrideGate)
        {
            string tierKey = (want3B4B && want8B9B) ? "3B-4B,8B-9B" : (want3B4B ? "3B-4B" : "8B-9B");
            SetFooterNotice("Checking <50% host performance compatibility & starting official GGUF download + gguf-recon scan (" + tierKey + ")...");
            SendMutatingCommandWithAdminPrompt(
                "Auto-Download & Malware-Scan Official GGUF Model (" + tierKey + ")",
                new IpcRequest
                {
                    Command = "PROVISION_OFFICIAL_GGUF_MODELS",
                    Key = tierKey,
                    BoolFlag = overrideGate
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.CommsStatus != null && _settingsWorkspace != null)
                    {
                        _settingsWorkspace.ApplyCommsRuntimeStatusOnly(r.CommsStatus);
                    }
                    if (r != null && r.LlmReport != null && _settingsWorkspace != null && r.LlmReport.ModelProvisionStatus != null)
                    {
                        _settingsWorkspace.UpdateOfficialModelProvisionVisual(r.LlmReport.ModelProvisionStatus);
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                    if (r != null && r.Ok)
                    {
                        EnsureLlamaInstallProgressPoller();
                    }
                },
                null);
        }

        private void RequestAutoInstallEmbeddedLlama(string preferredBackend)
        {
            SetFooterNotice("Provisioning official SHA-256 verified llama.cpp runtime into isolated non-admin sandbox...");
            SendMutatingCommandWithAdminPrompt(
                "Auto-Install Official Sandboxed llama.cpp Runtime (Outside Admin/SYSTEM)",
                new IpcRequest
                {
                    Command = "INSTALL_EMBEDDED_LLAMA_RUNTIME",
                    Key = string.IsNullOrWhiteSpace(preferredBackend) ? "auto" : preferredBackend
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.CommsStatus != null && _settingsWorkspace != null)
                    {
                        _settingsWorkspace.ApplyCommsRuntimeStatusOnly(r.CommsStatus);
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                    if (r != null && r.Ok)
                    {
                        EnsureLlamaInstallProgressPoller();
                    }
                },
                null);
        }

        private void RequestSaveCommsAndAlertsConfig(CommsAndAlertsConfig cfg)
        {
            if (cfg == null) return;
            System.Web.Script.Serialization.JavaScriptSerializer ser = new System.Web.Script.Serialization.JavaScriptSerializer();
            string payload = ser.Serialize(cfg);

            SendMutatingCommandWithAdminPrompt(
                "Save Emergency Alerts, Encrypted Gmail, SMS/Voice Preset List & Discord Bot Settings",
                new IpcRequest
                {
                    Command = "SAVE_COMMS_AND_ALERTS_CONFIG",
                    Value = payload
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.CommsStatus != null && _settingsWorkspace != null)
                    {
                        _settingsWorkspace.ApplyCommsAndAlertsStatus(r.CommsStatus);
                    }
                    if (r != null && _settingsWorkspace != null && !string.IsNullOrEmpty(r.Message))
                    {
                        _settingsWorkspace.ShowCommsActionFeedback(r.Ok, r.Message);
                    }
                    if (r != null && r.Snapshot != null)
                    {
                        _lastSnapshot = r.Snapshot;
                        ApplySnapshotToUi();
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void RequestTestEmergencyAlert(string channelKind, CommsAndAlertsConfig draftCfg)
        {
            System.Web.Script.Serialization.JavaScriptSerializer ser = new System.Web.Script.Serialization.JavaScriptSerializer();
            string payload = draftCfg != null ? ser.Serialize(draftCfg) : "";
            SetFooterNotice("Sending encrypted test alert (" + (channelKind ?? "All") + ")...");

            SendMutatingCommandWithAdminPrompt(
                "Send Emergency Test Alert (" + (channelKind ?? "All") + ")",
                new IpcRequest
                {
                    Command = "TEST_EMERGENCY_ALERT",
                    Key = channelKind ?? "All",
                    Value = payload
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.CommsStatus != null && _settingsWorkspace != null)
                    {
                        _settingsWorkspace.ApplyCommsRuntimeStatusOnly(r.CommsStatus);
                    }
                    if (r != null && _settingsWorkspace != null && !string.IsNullOrEmpty(r.Message))
                    {
                        _settingsWorkspace.ShowCommsActionFeedback(r.Ok, r.Message);
                    }
                    SetFooterNotice(r != null && !string.IsNullOrEmpty(r.Message) ? r.Message : "Test alert completed.");
                },
                null);
        }

        private void RequestTestDiscordBot(CommsAndAlertsConfig draftCfg)
        {
            System.Web.Script.Serialization.JavaScriptSerializer ser = new System.Web.Script.Serialization.JavaScriptSerializer();
            string payload = draftCfg != null ? ser.Serialize(draftCfg) : "";
            SetFooterNotice("Testing Private Discord Bot TLS connection & uploading live Dashboard PNG...");

            SendMutatingCommandWithAdminPrompt(
                "Test Private Discord Bot & Send Dashboard PNG",
                new IpcRequest
                {
                    Command = "TEST_DISCORD_BOT",
                    Value = payload
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.CommsStatus != null && _settingsWorkspace != null)
                    {
                        _settingsWorkspace.ApplyCommsRuntimeStatusOnly(r.CommsStatus);
                    }
                    if (r != null && _settingsWorkspace != null && !string.IsNullOrEmpty(r.Message))
                    {
                        _settingsWorkspace.ShowCommsActionFeedback(r.Ok, r.Message);
                    }
                    SetFooterNotice(r != null && !string.IsNullOrEmpty(r.Message) ? r.Message : "Discord Bot test completed.");
                },
                null);
        }

        private void RequestControlWebcamWatch(bool start, int intervalSeconds, int durationMinutes)
        {
            string desc = start
                ? string.Format("Start Timed Webcam Watch (Every {0}s for {1}m · 5-Min Batch Upload)", intervalSeconds, durationMinutes)
                : "Stop Timed Webcam Watch & Flush Buffered Contact Sheet";
            SetFooterNotice(desc + "...");

            SendMutatingCommandWithAdminPrompt(
                desc,
                new IpcRequest
                {
                    Command = "CONTROL_WEBCAM_WATCH",
                    Key = start ? "START" : "STOP",
                    Minutes = intervalSeconds,
                    Value = durationMinutes.ToString(CultureInfo.InvariantCulture)
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.CommsStatus != null && _settingsWorkspace != null)
                    {
                        _settingsWorkspace.ApplyCommsRuntimeStatusOnly(r.CommsStatus);
                    }
                    if (r != null && _settingsWorkspace != null && !string.IsNullOrEmpty(r.Message))
                    {
                        _settingsWorkspace.ShowCommsActionFeedback(r.Ok, r.Message);
                    }
                    SetFooterNotice(r != null && !string.IsNullOrEmpty(r.Message) ? r.Message : "Timed webcam watch updated.");
                },
                null);
        }

        private void RequestScanGgufModel(string ggufPath)
        {
            if (string.IsNullOrWhiteSpace(ggufPath))
            {
                SetFooterNotice("Select or enter a local .gguf model path first.");
                return;
            }
            SetFooterNotice("Running static gguf-recon Malware & Template AST scan on " + System.IO.Path.GetFileName(ggufPath) + "...");
            SendBackendCommandAsync(
                new IpcRequest
                {
                    Command = "SCAN_GGUF_MODEL",
                    Value = ggufPath
                },
                delegate(IpcResponse r)
                {
                    if (_forceExit) return;
                    if (r != null && r.GgufScanReport != null && _settingsWorkspace != null)
                    {
                        _settingsWorkspace.ApplyGgufScanReport(r.GgufScanReport);
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice("gguf-recon: " + r.Message);
                    }
                });
        }

        private void RequestCdrDisarmGgufModel(string ggufPath)
        {
            if (string.IsNullOrWhiteSpace(ggufPath))
            {
                SetFooterNotice("Select a local .gguf model path first.");
                return;
            }
            SetFooterNotice("Running Lossless Content Disarm & Reconstruction (CDR) on " + System.IO.Path.GetFileName(ggufPath) + "...");
            SendMutatingCommandWithAdminPrompt(
                "Run Lossless CDR Disarm on GGUF Model",
                new IpcRequest
                {
                    Command = "CDR_DISARM_GGUF_MODEL",
                    Key = ggufPath
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.GgufScanReport != null && _settingsWorkspace != null)
                    {
                        _settingsWorkspace.ApplyGgufScanReport(r.GgufScanReport);
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void RequestEnableEvent4688Audit()
        {
            SendMutatingCommandWithAdminPrompt(
                "Enable Windows Security Event 4688 (Process Creation) Auditing",
                new IpcRequest { Command = "ENABLE_EVENT_4688_AUDIT" },
                delegate(IpcResponse r)
                {
                    if (r != null && r.CommsStatus != null && _settingsWorkspace != null)
                    {
                        _settingsWorkspace.ApplyCommsRuntimeStatusOnly(r.CommsStatus);
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void RequestGenerateForensicReport(string outputDir)
        {
            SetFooterNotice("Generating PQC-signed Multi-Map Forensic Report (.docx / .html / .pdf)...");
            SendBackendCommandAsync(
                new IpcRequest
                {
                    Command = "GENERATE_FORENSIC_REPORT",
                    Key = "Holistic Blue-Team Network & System Forensic Assessment",
                    Value = outputDir
                },
                delegate(IpcResponse r)
                {
                    if (_forceExit) return;
                    if (r != null && r.Ok && r.GeneratedReport != null)
                    {
                        SetFooterNotice(r.GeneratedReport.StatusSummary + " -> " + r.GeneratedReport.DocxFilePath);
                        if (!string.IsNullOrEmpty(r.GeneratedReport.DocxFilePath))
                        {
                            WidgetTheme.OpenDirectoryInExplorerSafe(System.IO.Path.GetDirectoryName(r.GeneratedReport.DocxFilePath));
                        }
                    }
                    else
                    {
                        SetFooterNotice(r != null && !string.IsNullOrEmpty(r.Message) ? r.Message : "Report generation failed.");
                    }
                });
        }

        public void RequestSetLlmMode(string mode)
        {
            if (string.IsNullOrEmpty(mode)) return;
            string act = mode.Trim();
            bool prevAutoBeforeClick = _lastKnownLlmAuto;

            // 1. Instant <1 ms optimistic UI update across Top Banner & LLM Page + guard against stale in-flight GET_SNAPSHOT polls
            _pendingLlmModeMutationUntilUtc = DateTime.UtcNow.AddMilliseconds(1500);
            if (_lastSnapshot != null && _lastSnapshot.LlmStatus != null)
            {
                LlmStatusSummaryInfo opt = _lastSnapshot.LlmStatus;
                if (string.Equals(act, "ToggleAuto", StringComparison.OrdinalIgnoreCase))
                {
                    bool nextAuto = !string.Equals(opt.OperatingMode, "Auto", StringComparison.OrdinalIgnoreCase);
                    opt.OperatingMode = nextAuto ? "Auto" : "Stopped";
                    if (!nextAuto) opt.SweepInProgress = false;
                }
                else if (string.Equals(act, "Auto", StringComparison.OrdinalIgnoreCase))
                {
                    opt.OperatingMode = "Auto";
                }
                else if (string.Equals(act, "Stop", StringComparison.OrdinalIgnoreCase))
                {
                    opt.OperatingMode = "Stopped";
                    opt.SweepInProgress = false;
                }
                else if (string.Equals(act, "CancelSweep", StringComparison.OrdinalIgnoreCase))
                {
                    opt.SweepInProgress = false;
                    if (!string.Equals(opt.OperatingMode, "Auto", StringComparison.OrdinalIgnoreCase))
                    {
                        opt.OperatingMode = "Stopped";
                    }
                }
                else if (string.Equals(act, "Start", StringComparison.OrdinalIgnoreCase))
                {
                    opt.SweepInProgress = true;
                    if (!string.Equals(opt.OperatingMode, "Auto", StringComparison.OrdinalIgnoreCase))
                    {
                        opt.OperatingMode = "ManualSweep";
                    }
                }
                ApplyLlmButtonVisualStateImmediate(opt);
            }

            // Backward-compatible IPC action translation if running against a pre-v5.1.1 service binary in RAM
            string wireAct = act;
            if (_lastSnapshot != null &&
                !string.IsNullOrEmpty(_lastSnapshot.ServerVersion) &&
                string.CompareOrdinal(_lastSnapshot.ServerVersion, "5.1.1") < 0)
            {
                if (string.Equals(act, "ToggleAuto", StringComparison.OrdinalIgnoreCase))
                {
                    wireAct = prevAutoBeforeClick ? "Stop" : "Auto";
                }
                else if (string.Equals(act, "CancelSweep", StringComparison.OrdinalIgnoreCase))
                {
                    wireAct = "Stop";
                }
            }

            // 2. Fast-lane off-lock IPC dispatch so button clicks never wait behind background telemetry polls
            System.Threading.ThreadPool.QueueUserWorkItem(delegate
            {
                IpcResponse r = null;
                try
                {
                    r = SendPriorityBackendCommandOffLock(new IpcRequest
                    {
                        Command = "LLM_SET_MODE",
                        Key = wireAct
                    }, 4000);
                }
                catch (Exception ex)
                {
                    r = new IpcResponse { Ok = false, Message = ex.Message };
                }

                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_forceExit) return;
                    _pendingLlmModeMutationUntilUtc = DateTime.MinValue;
                    if (r != null && r.LlmReport != null && _llmWorkspace != null)
                    {
                        _llmWorkspace.ApplyOverviewReport(r.LlmReport);
                    }
                    if (r != null && r.Snapshot != null)
                    {
                        _lastSnapshot = r.Snapshot;
                        ApplySnapshotToUi();
                    }
                    else if (r != null && r.LlmReport != null && r.LlmReport.Status != null && _lastSnapshot != null)
                    {
                        _lastSnapshot.LlmStatus = r.LlmReport.Status;
                        ApplyLlmButtonVisualStateImmediate(r.LlmReport.Status);
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                }));
            });
        }

        public void ApplyLlmButtonVisualStateImmediate(LlmStatusSummaryInfo llmSt)
        {
            if (llmSt == null) return;
            bool isAuto = string.Equals(llmSt.OperatingMode, "Auto", StringComparison.OrdinalIgnoreCase);
            bool isSweeping = llmSt.SweepInProgress || string.Equals(llmSt.OperatingMode, "ManualSweep", StringComparison.OrdinalIgnoreCase);
            _lastKnownLlmAuto = isAuto;
            _lastKnownLlmSweeping = isSweeping;

            if (_llmWorkspace != null)
            {
                _llmWorkspace.ApplyStatusSummaryFast(llmSt);
            }
        }

        private void RequestTargetedLlmInvestigation(int pid, string procOrSvc, string remoteIp, string domain, string question)
        {
            if (!IsLlmActivatedNow())
            {
                SetFooterNotice("Activate LLM in Settings first to run Multi-Agent LLM Forensic Analysis.");
                return;
            }

            SelectTab(11);
            SetFooterNotice("Dispatching Defensive Forensics Director & Sub-Agents for targeted analysis & Discovery Map...");

            SendBackendCommandAsync(
                new IpcRequest
                {
                    Command = "LLM_ANALYZE_TARGET",
                    Minutes = pid,
                    Key = procOrSvc ?? "",
                    DstFilter = remoteIp ?? "",
                    DomainFilter = domain ?? "",
                    Extra = question ?? "",
                    BoolFlag = false
                },
                delegate(IpcResponse r)
                {
                    if (_forceExit) return;
                    if (r != null && r.LlmReport != null && _llmWorkspace != null)
                    {
                        _llmWorkspace.ApplyOverviewReport(r.LlmReport);
                    }
                    if (r != null && r.Snapshot != null)
                    {
                        _lastSnapshot = r.Snapshot;
                        ApplySnapshotToUi();
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                });
        }

        private void AskLlmAnalystAndOpenDiscoveryMap(int pid, string procOrSvc, string remoteIp, string domain)
        {
            if (!IsLlmActivatedNow() || !IsPermissionAllowedInUi(PermissionCatalog.LlmViewAndUse))
            {
                SetFooterNotice("Access denied: LLM Analyst & Discovery Map is restricted for your account.");
                return;
            }
            SelectTab(11);
            if (_llmWorkspace != null)
            {
                _llmWorkspace.SwitchSubPage(2);
            }
            RequestTargetedLlmInvestigation(
                pid,
                procOrSvc,
                remoteIp,
                domain,
                "Investigate this target across process lineage, Microsoft catalog/Authenticode trust, VirusTotal, and network traffic, and produce a Forensic Discovery Map report.");
        }

        private void OnForensicsRequestLlmAssistance(ProcessForensicReport rep)
        {
            if (rep == null || !IsLlmActivatedNow()) return;
            string assoc = (rep.AssociatedService ?? "").Trim();
            int parenIdx = assoc.IndexOf('(');
            string svcShort = parenIdx > 0 ? assoc.Substring(0, parenIdx).Trim() : assoc;
            string procOrSvc = !string.IsNullOrEmpty(svcShort) &&
                               svcShort.IndexOf("Standalone", StringComparison.OrdinalIgnoreCase) < 0 &&
                               svcShort.IndexOf("None", StringComparison.OrdinalIgnoreCase) < 0
                ? ((rep.ProcessName ?? "svchost.exe") + " [" + svcShort + "]")
                : (rep.ProcessName ?? "");
            AskLlmAnalystAndOpenDiscoveryMap(rep.ProcessId, procOrSvc, "", "");
        }

        private void RequestBatchOverrideLlmDecisions(IList<LlmDecisionRecord> records, string actionCode)
        {
            if (records == null || records.Count == 0 || string.IsNullOrEmpty(actionCode)) return;
            if (records.Count == 1)
            {
                string singleAct = actionCode == "TOGGLE_IGNORE"
                    ? (records[0].IsIgnored ? "UNIGNORE" : "IGNORE")
                    : actionCode;
                RequestOverrideLlmDecision(records[0], singleAct);
                return;
            }

            List<IpcRequest> reqs = new List<IpcRequest>(records.Count);
            for (int i = 0; i < records.Count; i++)
            {
                LlmDecisionRecord rec = records[i];
                if (rec == null || string.IsNullOrEmpty(rec.Id)) continue;
                string actUpper = (actionCode == "TOGGLE_IGNORE"
                    ? (rec.IsIgnored ? "UNIGNORE" : "IGNORE")
                    : actionCode).Trim().ToUpperInvariant();
                reqs.Add(new IpcRequest
                {
                    Command = "LLM_OVERRIDE_DECISION",
                    Key = rec.Id,
                    Value = actUpper
                });
            }
            if (reqs.Count == 0) return;

            SendBatchMutatingCommandsWithSingleAdminPrompt(
                string.Format("Apply operator override '{0}' to {1} checked LLM finding(s)", actionCode, reqs.Count),
                reqs,
                delegate(IpcResponse lastResp, int okCount)
                {
                    if (lastResp != null && lastResp.LlmReport != null && _llmWorkspace != null)
                    {
                        _llmWorkspace.ApplyOverviewReport(lastResp.LlmReport);
                    }
                    if (lastResp != null && lastResp.Snapshot != null)
                    {
                        _lastSnapshot = lastResp.Snapshot;
                        ApplySnapshotToUi();
                    }
                    SetFooterNotice(string.Format("Applied '{0}' across {1} of {2} checked LLM finding(s).", actionCode, okCount, reqs.Count));
                });
        }

        private void RequestOverrideLlmDecision(LlmDecisionRecord rec, string action)
        {
            if (rec == null || string.IsNullOrEmpty(action)) return;
            string actUpper = action.Trim().ToUpperInvariant();

            SendMutatingCommandWithAdminPrompt(
                string.Format("Apply operator override '{0}' to LLM finding ({1})", actUpper, rec.TargetDisplay ?? rec.Id),
                new IpcRequest
                {
                    Command = "LLM_OVERRIDE_DECISION",
                    Key = rec.Id,
                    Value = actUpper
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.LlmReport != null && _llmWorkspace != null)
                    {
                        _llmWorkspace.ApplyOverviewReport(r.LlmReport);
                    }
                    if (r != null && r.Snapshot != null)
                    {
                        _lastSnapshot = r.Snapshot;
                        ApplySnapshotToUi();
                    }
                    // If using rolling-upgrade fallback against pre-1.6.0 service, also mirror ALLOW/BLOCK into active WFP policy
                    if (_usingRemoteService &&
                        !string.IsNullOrEmpty(_remoteServiceVersion) &&
                        !string.Equals(_remoteServiceVersion, AppConstants.Version, StringComparison.Ordinal))
                    {
                        string netTarget = !string.IsNullOrEmpty(rec.TargetIp) ? rec.TargetIp : rec.TargetDomain;
                        if (!string.IsNullOrEmpty(netTarget))
                        {
                            if (actUpper == "ALLOW")
                            {
                                SendBackendCommandAsync(new IpcRequest
                                {
                                    Command = "ADD_ALLOW",
                                    Key = !string.IsNullOrEmpty(rec.TargetIp) ? "Ip" : "Domain",
                                    Value = netTarget,
                                    Minutes = 0,
                                    Extra = "Operator Allowed from LLM Deck"
                                }, null);
                            }
                            else if (actUpper == "BLOCK")
                            {
                                SendBackendCommandAsync(new IpcRequest
                                {
                                    Command = "ADD_QUICK_BLOCK",
                                    Value = netTarget,
                                    Minutes = 0
                                }, null);
                            }
                        }
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void SyncLlmDashboardVisibilityAndControls(LlmStatusSummaryInfo llmSt)
        {
            bool llmOn = IsLicenseTierAllowedInUi(3) && llmSt != null && llmSt.ActivateLlm;
            if (_liveAiAvatarDock != null && llmSt != null)
            {
                string prov = (llmSt.ProviderDisplay ?? "").Trim();
                string mod = (llmSt.ModelDisplay ?? "").Trim();
                string badge = !string.IsNullOrEmpty(prov) && !string.IsNullOrEmpty(mod)
                    ? (prov + " · " + mod)
                    : (!string.IsNullOrEmpty(mod) ? mod : (!string.IsNullOrEmpty(prov) ? prov : "Active LLM · 5-Layer Gates"));
                _liveAiAvatarDock.UpdateModelBadge(badge);
            }
            if (!llmOn && _liveAiAvatarDock != null)
            {
                _liveAiAvatarDock.Visibility = Visibility.Collapsed;
            }
            else
            {
                SyncAiAvatarDockVisibility();
            }
            if (_tabButtons != null && _tabButtons.Length > 11 && _tabButtons[11] != null)
            {
                Visibility targetVis = llmOn ? Visibility.Visible : Visibility.Collapsed;
                if (_tabButtons[11].Visibility != targetVis)
                {
                    _tabButtons[11].Visibility = targetVis;
                }
                if (!Equals(_tabButtons[11].Content, "LLM"))
                {
                    _tabButtons[11].Content = "LLM";
                }
            }

            if (_forensicsWorkspace != null)
            {
                _forensicsWorkspace.ConfigureLlmAssistance(OnForensicsRequestLlmAssistance, llmOn);
            }

            if (!llmOn && _activeTabIndex == 11)
            {
                int nextAfterLlm = IsMainTabAllowedForCurrentAccount(10) ? 10 : ResolveSafeFallbackMainTab();
                if (nextAfterLlm != _activeTabIndex)
                {
                    SelectTab(nextAfterLlm);
                }
            }

            if (llmOn && llmSt != null && DateTime.UtcNow >= _pendingLlmModeMutationUntilUtc)
            {
                bool isAuto = string.Equals(llmSt.OperatingMode, "Auto", StringComparison.OrdinalIgnoreCase);
                bool isSweeping = llmSt.SweepInProgress || string.Equals(llmSt.OperatingMode, "ManualSweep", StringComparison.OrdinalIgnoreCase);
                _lastKnownLlmAuto = isAuto;
                _lastKnownLlmSweeping = isSweeping;
            }

            if (_llmWorkspace != null && llmSt != null && DateTime.UtcNow >= _pendingLlmModeMutationUntilUtc)
            {
                _llmWorkspace.ApplyStatusSummaryFast(llmSt);
            }

            if (_warmachineBottomBanner != null)
            {
                _warmachineBottomBanner.SetLlmEnabled(llmOn && !_isCompactAuthWindowMode);
                SyncFooterBottomCornersForBanner(llmOn && _warmachineBottomBanner.IsPinned);
                if (!_bannerShowcaseLocked &&
                    _warmachineBottomBanner.ShouldPollLiveTelemetry &&
                    (DateTime.UtcNow - _lastBannerTelemetryPollUtc).TotalSeconds >= 3.5)
                {
                    RequestRefreshWarmachineBannerTelemetry(
                        _warmachineBottomBanner.SelectedPowerRange,
                        _warmachineBottomBanner.PowerZoomStartTs,
                        _warmachineBottomBanner.PowerZoomEndTs,
                        false);
                }
            }

            bool nowInProgress = llmSt != null && llmSt.SweepInProgress;
            if (!_showcaseServiceMode &&
                ((_wasLlmSweepInProgress && !nowInProgress) ||
                 (llmOn && _activeTabIndex == 11 && (DateTime.UtcNow - _lastLlmOverviewRefreshUtc).TotalSeconds >= 4.0)))
            {
                RequestRefreshLlmOverview(null);
            }
            if (!_showcaseServiceMode && _activeTabIndex == 12 && (DateTime.UtcNow - _lastThreatVaultRefreshUtc).TotalSeconds >= 6.0)
            {
                RequestRefreshThreatVaultOverview();
            }
            _wasLlmSweepInProgress = nowInProgress;
        }

        private void SyncFooterBottomCornersForBanner(bool fullBottomBarVisible)
        {
            if (_expFooterBorder == null) return;
            CornerRadius target = fullBottomBarVisible ? new CornerRadius(0) : new CornerRadius(0, 0, 10, 10);
            if (_expFooterBorder.CornerRadius != target)
            {
                _expFooterBorder.CornerRadius = target;
            }
        }

        private void RequestRefreshWarmachineBannerTelemetry(string rangeKey, long zoomStartTs, long zoomEndTs, bool ensureInventorySync)
        {
            if (_bannerShowcaseLocked || _warmachineBottomBanner == null) return;
            if (!ensureInventorySync && System.Threading.Interlocked.CompareExchange(ref _bannerTelemetryInFlight, 1, 0) != 0)
            {
                return;
            }
            _lastBannerTelemetryPollUtc = DateTime.UtcNow;
            int customPsu = UserDisplaySettings.Current.CustomPsuWatts;
            IpcRequest req = new IpcRequest
            {
                Command = "GET_LLM_BANNER_TELEMETRY",
                Key = string.IsNullOrEmpty(rangeKey) ? "1h" : rangeKey,
                StartIso = zoomStartTs > 0 ? zoomStartTs.ToString(CultureInfo.InvariantCulture) : "",
                EndIso = zoomEndTs > 0 ? zoomEndTs.ToString(CultureInfo.InvariantCulture) : "",
                Minutes = customPsu > 0 ? customPsu : 0,
                BoolFlag = ensureInventorySync
            };

            SendBackendCommandAsync(req, delegate(IpcResponse r)
            {
                if (!ensureInventorySync)
                {
                    System.Threading.Interlocked.Exchange(ref _bannerTelemetryInFlight, 0);
                }
                if (_forceExit || _bannerShowcaseLocked || _warmachineBottomBanner == null) return;
                if (r != null && r.Ok && r.BannerTelemetry != null)
                {
                    _warmachineBottomBanner.ApplyTelemetrySnapshot(r.BannerTelemetry);
                    SyncFooterBottomCornersForBanner(_warmachineBottomBanner.ShouldPollLiveTelemetry && _warmachineBottomBanner.IsPinned);
                }
            });
        }

        private void RequestResetWarmachineContextCounter()
        {
            if (_bannerShowcaseLocked) return;
            SendBackendCommandAsync(new IpcRequest { Command = "RESET_LLM_CONTEXT_COUNTER" }, delegate(IpcResponse r)
            {
                if (_forceExit || _warmachineBottomBanner == null) return;
                if (r != null && r.Ok && r.BannerTelemetry != null)
                {
                    _warmachineBottomBanner.ApplyTelemetrySnapshot(r.BannerTelemetry);
                    SetFooterNotice(r.Message ?? "Session context token counter reset to 0.");
                }
            });
        }

        public void InjectWarmachineBannerShowcase(WarmachineBannerTelemetrySnapshot snap, bool activateLlmUi)
        {
            _bannerShowcaseLocked = true;
            if (_lastSnapshot != null)
            {
                if (_lastSnapshot.LlmStatus == null) _lastSnapshot.LlmStatus = new LlmStatusSummaryInfo();
                _lastSnapshot.LlmStatus.ActivateLlm = activateLlmUi;
                _lastSnapshot.LlmStatus.OperatingMode = activateLlmUi ? "Auto" : "Stopped";
                if (activateLlmUi)
                {
                    if (string.IsNullOrEmpty(_lastSnapshot.LlmStatus.ProviderDisplay))
                        _lastSnapshot.LlmStatus.ProviderDisplay = "Sandboxed GGUF (Non-Admin Low-Integrity)";
                    if (string.IsNullOrEmpty(_lastSnapshot.LlmStatus.ModelDisplay))
                        _lastSnapshot.LlmStatus.ModelDisplay = "Qwen3-8B-Q4_K_M";
                }
                SyncLlmDashboardVisibilityAndControls(_lastSnapshot.LlmStatus);
            }
            if (_warmachineBottomBanner != null)
            {
                _warmachineBottomBanner.SetLlmEnabled(activateLlmUi);
                if (snap != null)
                {
                    _warmachineBottomBanner.ApplyTelemetrySnapshot(snap);
                }
                SyncFooterBottomCornersForBanner(activateLlmUi && _warmachineBottomBanner.IsPinned);
            }
        }

        private void RequestLoadSoftwareLogStream(string streamName)
        {
            if (_settingsShowcaseLocked) return;
            SendBackendCommandAsync(
                new IpcRequest
                {
                    Command = "GET_SOFTWARE_LOGS",
                    Key = string.IsNullOrEmpty(streamName) ? "winsecurepc-app.log" : streamName,
                    Minutes = 300
                },
                delegate(IpcResponse r)
                {
                    if (_forceExit || _settingsShowcaseLocked) return;
                    if (r != null && r.Ok && r.SoftwareLogsReport != null && _settingsWorkspace != null)
                    {
                        _settingsWorkspace.ApplyReport(r.SoftwareLogsReport);
                    }
                });
        }

        private void RequestSaveSoftwareLogPolicy(SoftwareLogPolicyConfig cfg, string selectedStream)
        {
            if (cfg == null) return;
            _settingsShowcaseLocked = false;
            SendMutatingCommandWithAdminPrompt(
                string.Format("Save Software Log Policy ({0} MB max · {1}d retention · {2} archives)", cfg.MaxSizeMb, cfg.RetentionDays, cfg.MaxRotations),
                new IpcRequest
                {
                    Command = "SAVE_LOG_POLICY",
                    Key = cfg.MaxSizeMb.ToString(),
                    Value = cfg.RetentionDays.ToString(),
                    Extra = cfg.MaxRotations.ToString(),
                    BoolFlag = cfg.CompressArchives,
                    ServiceFilter = cfg.WriteJsonlMirror ? "1" : "0",
                    DirFilter = cfg.SuppressLoopbackNoise ? "1" : "0",
                    DomainFilter = selectedStream ?? "winsecurepc-app.log"
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.SoftwareLogsReport != null)
                    {
                        if (_settingsWorkspace != null) _settingsWorkspace.ApplyReport(r.SoftwareLogsReport);
                        if (_adminMainWorkspace != null) _adminMainWorkspace.ApplyLoggingGovernanceReport(r.SoftwareLogsReport);
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void RequestRotateSoftwareLogsNow(string selectedStream)
        {
            _settingsShowcaseLocked = false;
            SendMutatingCommandWithAdminPrompt(
                "Rotate, GZip-compress & prune WinSecurePC software log archives now",
                new IpcRequest
                {
                    Command = "ROTATE_LOGS_NOW",
                    Key = selectedStream ?? "winsecurepc-app.log"
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.SoftwareLogsReport != null)
                    {
                        if (_settingsWorkspace != null) _settingsWorkspace.ApplyReport(r.SoftwareLogsReport);
                        if (_adminMainWorkspace != null) _adminMainWorkspace.ApplyLoggingGovernanceReport(r.SoftwareLogsReport);
                    }
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        public void InjectSettingsShowcaseReport(SoftwareLogsOverviewReport rep)
        {
            _settingsShowcaseLocked = true;
            if (_settingsWorkspace != null && rep != null)
            {
                UpdateLayout();
                _settingsWorkspace.ApplyReport(rep);
            }
        }

        private void RequestAccessTopologyQuery(string windowPreset, string startLocal, string endLocal, bool forceSync)
        {
            if (_accessShowcaseLocked && !forceSync) return;
            _accessShowcaseLocked = false;
            _lastAccessAutoSyncUtc = DateTime.UtcNow;

            if (forceSync)
            {
                SetFooterNotice("Syncing Windows Security / TS-LSM / OpenSSH Event Logs & Live WTS/Socket sessions...");
            }

            SendBackendCommandAsync(
                new IpcRequest
                {
                    Command = "GET_ACCESS_TOPOLOGY",
                    Key = string.IsNullOrEmpty(windowPreset) ? "7d" : windowPreset,
                    StartIso = startLocal ?? "",
                    EndIso = endLocal ?? "",
                    BoolFlag = forceSync
                },
                delegate(IpcResponse r)
                {
                    if (_forceExit || (_accessShowcaseLocked && !forceSync)) return;
                    if (r != null && r.Ok && r.AccessReport != null)
                    {
                        if (_accessWorkspace != null)
                        {
                            _accessWorkspace.ApplyReport(r.AccessReport);
                        }
                        if (forceSync && !string.IsNullOrEmpty(r.AccessReport.StatusNote))
                        {
                            SetFooterNotice("Local System Analysis: " + r.AccessReport.StatusNote);
                        }
                    }
                    else if (forceSync)
                    {
                        SetFooterNotice(r != null && !string.IsNullOrEmpty(r.Message) ? r.Message : "Access topology sync unavailable.");
                    }
                });
        }

        public void InjectAccessTopologyShowcaseReport(AccessTopologyReport rep)
        {
            _accessShowcaseLocked = true;
            if (_accessWorkspace != null && rep != null)
            {
                UpdateLayout();
                _accessWorkspace.SwitchViewpoint(AccessFlowWorkspaceControl.ViewTieredFlow);
                _accessWorkspace.ApplyReport(rep);
            }
        }

        public void SwitchAccessViewpointShowcase(string viewpoint)
        {
            if (_accessWorkspace != null)
            {
                _accessWorkspace.SwitchViewpoint(viewpoint);
                UpdateLayout();
            }
        }

        public string AccessActiveViewpoint
        {
            get { return _accessWorkspace != null ? _accessWorkspace.ActiveViewpoint : ""; }
        }

        public void ResetAccessMapShowcase()
        {
            if (_accessWorkspace != null)
            {
                _accessWorkspace.ResetMapToDefault();
                UpdateLayout();
            }
        }

        public void SwitchForensicsViewpointShowcase(string viewpoint)
        {
            if (_forensicsWorkspace != null)
            {
                _forensicsWorkspace.SwitchViewpoint(viewpoint);
                UpdateLayout();
            }
        }

        public string ForensicsActiveViewpoint
        {
            get { return _forensicsWorkspace != null ? _forensicsWorkspace.ActiveViewpoint : ""; }
        }

        public void ResetForensicsMapShowcase()
        {
            if (_forensicsWorkspace != null)
            {
                _forensicsWorkspace.ResetMapToDefault();
                UpdateLayout();
            }
        }

        public bool AreBothForensicsGraphsCollapsedByDefault()
        {
            return _forensicsWorkspace != null && !_forensicsWorkspace.IsRightDockVisible &&
                   _accessWorkspace != null && !_accessWorkspace.IsRightDockVisible;
        }

        public void VerifyBannerFontWhoisCopyAndBrightnessInvariants()
        {
            if (_topLivePillCount == null || _topLanPillCount == null || _topBlockedPillCount == null || _topLoggedPillCount == null || _expTotalDataValText == null)
            {
                throw new InvalidOperationException("Top banner status pill count TextBlocks must be initialized.");
            }
            if (Math.Abs(_topLivePillCount.FontSize - 12.6) > 0.05 ||
                Math.Abs(_topLanPillCount.FontSize - 12.6) > 0.05 ||
                Math.Abs(_topBlockedPillCount.FontSize - 12.6) > 0.05 ||
                Math.Abs(_topLoggedPillCount.FontSize - 12.6) > 0.05 ||
                Math.Abs(_expTotalDataValText.FontSize - 11.6) > 0.05)
            {
                throw new InvalidOperationException("Top banner connection counts must be +1 font size (12.6) while Data stays 11.6.");
            }
            if (_liveGrid == null || _liveGrid.SelectionUnit != DataGridSelectionUnit.FullRow ||
                _loggingGrid == null || _loggingGrid.SelectionUnit != DataGridSelectionUnit.FullRow)
            {
                throw new InvalidOperationException("DataGrids must keep FullRow single-click highlight while supporting Ctrl+C copy and double-click Forensics.");
            }
            if (_loggingGrid.Items.Count > 0)
            {
                string rowCopy = WidgetTheme.FormatDataGridRowCopyText(_loggingGrid, _loggingGrid.Items[0]);
                if (string.IsNullOrEmpty(rowCopy) || rowCopy.IndexOf('\t') < 0)
                {
                    throw new InvalidOperationException("Ctrl+C row formatter must extract non-empty tab-separated columns including template columns.");
                }
            }
        }

        public void VerifyAndApplyZoomOutFitSpreadShowcase()
        {
            if (_forensicsWorkspace == null || _forensicsWorkspace.MapCamera == null)
            {
                throw new InvalidOperationException("Forensics map camera missing!");
            }
            MapViewportCamera cam = _forensicsWorkspace.MapCamera;
            // Step zoom out down to 35%
            while (cam.TargetOrCurrentZoom > 0.36)
            {
                cam.StepZoomPercent(-10, false);
            }
            double zoomedOutLevel = cam.TargetOrCurrentZoom;
            cam.TriggerExplicitFit(false);
            UpdateLayout();
            if (cam.TargetOrCurrentZoom > zoomedOutLevel + 0.005)
            {
                throw new InvalidOperationException("Explicit Fit after zooming out zoomed back in (" + cam.TargetOrCurrentZoom + " > " + zoomedOutLevel + ")!");
            }
        }

        public LiveMapPopoutWindow OpenAccessPopoutShowcase()
        {
            if (_accessWorkspace != null)
            {
                return _accessWorkspace.OpenPopoutMapWindow();
            }
            return null;
        }

        public bool VerifyAccessPopoutInteractiveUnlock()
        {
            if (_accessWorkspace == null || _accessWorkspace.PopoutInteractiveNodeCount <= 0)
                return false;
            if (!_accessWorkspace.SimulatePopoutDragFirstNodeForVerification(18.0, 12.0))
                return false;
            return _accessWorkspace.SimulatePopoutDragFirstNodeForVerification(-18.0, -12.0);
        }

        public LiveMapPopoutWindow OpenForensicsPopoutShowcase()
        {
            if (_forensicsWorkspace != null)
            {
                return _forensicsWorkspace.OpenPopoutMapWindow();
            }
            return null;
        }

        public bool VerifyForensicsPopoutInteractiveUnlock()
        {
            if (_forensicsWorkspace == null || _forensicsWorkspace.PopoutInteractiveNodeCount <= 0)
                return false;
            return _forensicsWorkspace.SimulatePopoutDragFirstNodeForVerification(20.0, 14.0);
        }

        private void RefreshForensicTargetCombo()
        {
            if (_forensicsWorkspace != null && _lastSnapshot != null)
            {
                _forensicsWorkspace.RefreshTargetCombo(_lastSnapshot);
            }
        }

        private static BitmapImage LoadBitmapUnlocked(string path)
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return null;
            try
            {
                byte[] bytes = File.ReadAllBytes(path);
                using (MemoryStream ms = new MemoryStream(bytes))
                {
                    BitmapImage bi = new BitmapImage();
                    bi.BeginInit();
                    bi.CacheOption = BitmapCacheOption.OnLoad;
                    bi.StreamSource = ms;
                    bi.EndInit();
                    bi.Freeze();
                    return bi;
                }
            }
            catch
            {
                return null;
            }
        }

        // --- TAB 6: ABOUT PAGE (SecurePC v6 Executive Design + CNSA 2.0 Post-Quantum Cryptography Blurb & Live Telemetry) ---
        private Grid BuildAboutPanel()
        {
            Grid host = new Grid();
            ScrollViewer sv = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
            };

            StackPanel root = new StackPanel { Margin = new Thickness(4, 2, 6, 6) };

            // =====================================================================
            // 1. HERO CARD (Banner Left + Brand, Overview, Stoic PQC Blurb & Actions Right)
            // =====================================================================
            Border heroCard = new Border
            {
                Background = new SolidColorBrush(Color.FromArgb(215, 11, 18, 30)),
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(16, 11, 18, 11),
                Margin = new Thickness(0, 0, 0, 10)
            };

            Grid heroGrid = new Grid();
            heroGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.42, GridUnitType.Star), MaxWidth = 365 });
            heroGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2.95, GridUnitType.Star) });

            string bannerImgPath = System.IO.Path.Combine(_baseDir, "assets", "winsecurepc_banner.png");
            if (!File.Exists(bannerImgPath))
            {
                string altBanner = System.IO.Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "assets", "winsecurepc_banner.png");
                if (File.Exists(altBanner)) bannerImgPath = altBanner;
            }
            BitmapImage bannerBmp = LoadBitmapUnlocked(bannerImgPath);
            if (bannerBmp != null)
            {
                Image heroImg = new Image
                {
                    Source = bannerBmp,
                    Stretch = Stretch.Uniform,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center
                };
                RenderOptions.SetBitmapScalingMode(heroImg, BitmapScalingMode.HighQuality);

                Border artFrame = new Border
                {
                    Background = WidgetTheme.BrushWindowBg,
                    BorderBrush = WidgetTheme.BrushBorderBright,
                    BorderThickness = new Thickness(1.1),
                    CornerRadius = new CornerRadius(8),
                    Padding = new Thickness(4),
                    Margin = new Thickness(0, 0, 18, 0),
                    VerticalAlignment = VerticalAlignment.Center,
                    Cursor = Cursors.Hand,
                    ToolTip = "WinSecurePC — Enterprise Kernel WFP Firewall, Forensics & Post-Quantum Security (https://github.com/CROWInnovations/WinSecurePC)",
                    Child = heroImg
                };
                WidgetTheme.WireSafeSingleClick(artFrame, delegate { OpenExternalUrl("https://github.com/CROWInnovations/WinSecurePC"); }, false, true);
                Grid.SetColumn(artFrame, 0);
                heroGrid.Children.Add(artFrame);
            }

            StackPanel heroText = new StackPanel { VerticalAlignment = VerticalAlignment.Center };

            // Top capability pills (matching SecurePC console-about.png)
            WrapPanel badgeRow = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 7) };
            badgeRow.Children.Add(MakeAboutPillBadge("WINDOWS 11 | 10 | SERVER (x64)", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim));
            badgeRow.Children.Add(MakeAboutPillBadge("NATIVE WPF + KERNEL WFP", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim));
            badgeRow.Children.Add(MakeAboutPillBadge("POST-QUANTUM CRYPTO", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim));
            badgeRow.Children.Add(MakeAboutPillBadge("100% LOCAL OFFLINE", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim));
            heroText.Children.Add(badgeRow);

            // Brand Title + Version Pill + Attribution
            StackPanel titleLine = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 0, 4) };
            UIElement miniShield = TrayShieldIconRenderer.CreateVectorShieldGraphic(22, WidgetTheme.BrushEmerald);
            FrameworkElement miniShieldFe = miniShield as FrameworkElement;
            if (miniShieldFe != null) miniShieldFe.Margin = new Thickness(0, 0, 8, 0);
            titleLine.Children.Add(miniShield);
            titleLine.Children.Add(WidgetTheme.MakeSingleLineText("Win", 20.5, FontWeights.Bold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi));
            titleLine.Children.Add(WidgetTheme.MakeSingleLineText("SecurePC", 20.5, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontUi));

            Border verPill = new Border
            {
                Background = WidgetTheme.BrushEmeraldDim,
                BorderBrush = WidgetTheme.BrushEmerald,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(8, 1.5, 8, 1.5),
                Margin = new Thickness(10, 0, 8, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = WidgetTheme.MakeSingleLineText("v" + AppConstants.Version, 10.6, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono)
            };
            titleLine.Children.Add(verPill);

            TextBlock byCrow = WidgetTheme.MakeSingleLineText("by CROW Innovations", 11.4, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            byCrow.VerticalAlignment = VerticalAlignment.Center;
            titleLine.Children.Add(byCrow);
            heroText.Children.Add(titleLine);

            heroText.Children.Add(new TextBlock
            {
                Text = "Enterprise-Grade Windows Kernel WFP Firewall, Live Socket Telemetry & Post-Quantum Forensics Suite",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 12.6,
                FontWeight = FontWeights.SemiBold,
                Foreground = WidgetTheme.BrushCyan,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 6)
            });

            heroText.Children.Add(new TextBlock
            {
                Text = "Standalone, zero-cloud-dependency kernel firewall, real-time socket telemetry monitor, and endpoint process & access forensics suite for Windows 11, 10, and Windows Server. Enforces FVEY-aware regional and TLD perimeter blocking via Windows Filtering Platform while giving defenders full visibility into sockets, X.509 certificates, host access vectors, and process execution lineage.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.9,
                Foreground = WidgetTheme.BrushTextSecondary,
                TextWrapping = TextWrapping.Wrap,
                LineHeight = 17.4,
                Margin = new Thickness(0, 0, 0, 9)
            });

            // Stoic PQC Callout Box (Direct SecurePC v6 Parity)
            Border pqcCallout = new Border
            {
                Background = new SolidColorBrush(Color.FromArgb(20, 16, 185, 129)),
                BorderBrush = WidgetTheme.BrushEmerald,
                BorderThickness = new Thickness(2.6, 0, 0, 0),
                CornerRadius = new CornerRadius(0, 5, 5, 0),
                Padding = new Thickness(11, 6, 11, 7),
                Margin = new Thickness(0, 0, 0, 9)
            };

            StackPanel pqcStack = new StackPanel();
            Grid pqcHdr = new Grid { Margin = new Thickness(0, 0, 0, 4) };
            pqcHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            pqcHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock pqcTitle = WidgetTheme.MakeSingleLineText(
                "POST-QUANTUM CRYPTOGRAPHY — BUILT FOR WHAT COMES NEXT",
                10.2,
                FontWeights.Bold,
                WidgetTheme.BrushEmerald,
                WidgetTheme.FontMono);
            Grid.SetColumn(pqcTitle, 0);
            pqcHdr.Children.Add(pqcTitle);

            _aboutPqcCalloutTierText = WidgetTheme.MakeSingleLineText(
                "CNSA-2.0-FULL-DUAL · FIPS 203/204/205",
                9.8,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            _aboutPqcCalloutTierText.Margin = new Thickness(10, 0, 0, 0);
            Grid.SetColumn(_aboutPqcCalloutTierText, 1);
            pqcHdr.Children.Add(_aboutPqcCalloutTierText);
            pqcStack.Children.Add(pqcHdr);

            TextBlock pqcBlurb = new TextBlock
            {
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.7,
                Foreground = WidgetTheme.BrushTextPrimary,
                TextWrapping = TextWrapping.Wrap,
                LineHeight = 17.2
            };
            pqcBlurb.Inlines.Add(new Run("Standard encryption was built for yesterday's computers. Adversaries already capture encrypted data today, waiting for quantum machines strong enough to crack it open. WinSecurePC stands ahead of that curve—sealing your security policies, keys, and audit checkpoints with next-generation "));
            pqcBlurb.Inlines.Add(new Run("Post-Quantum Cryptography") { FontWeight = FontWeights.Bold, Foreground = WidgetTheme.BrushSoftWhite });
            pqcBlurb.Inlines.Add(new Run(" ("));
            pqcBlurb.Inlines.Add(new Run("ML-KEM-1024, ML-DSA-87, and SLH-DSA-256f") { FontFamily = WidgetTheme.FontMono, FontSize = 11.1, Foreground = WidgetTheme.BrushEmerald });
            pqcBlurb.Inlines.Add(new Run("). It is the future of encryption, and WinSecurePC puts your Windows system on the leading edge so your records remain tamper-proof today and unbreakable tomorrow."));
            pqcStack.Children.Add(pqcBlurb);
            pqcCallout.Child = pqcStack;
            heroText.Children.Add(pqcCallout);

            // Action Buttons Row
            WrapPanel linkRow = new WrapPanel { Orientation = Orientation.Horizontal };
            Button repoBtn = WidgetTheme.MakeTacticalButton("WinSecurePC GitHub ↗", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(11, 4, 11, 4));
            repoBtn.Margin = new Thickness(0, 0, 7, 4);
            repoBtn.Click += delegate { OpenExternalUrl("https://github.com/CROWInnovations/WinSecurePC"); };
            linkRow.Children.Add(repoBtn);

            Button orgBtn = WidgetTheme.MakeTacticalButton("CROW Innovations ↗", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(11, 4, 11, 4));
            orgBtn.Margin = new Thickness(0, 0, 7, 4);
            orgBtn.Click += delegate { OpenExternalUrl("https://github.com/CROWInnovations"); };
            linkRow.Children.Add(orgBtn);

            Button verifyPqcBtn = WidgetTheme.MakeTacticalButton("✓ Verify PQC Vault & Chain", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(11, 4, 11, 4));
            verifyPqcBtn.Margin = new Thickness(0, 0, 7, 4);
            verifyPqcBtn.ToolTip = "Run live ML-KEM-1024 DEK decapsulation, SHA-512 hash-chain linkage & ML-DSA-87 / SLH-DSA-256f signature audit";
            verifyPqcBtn.Click += delegate { RunLivePqcVaultVerification(); };
            linkRow.Children.Add(verifyPqcBtn);

            Button openVaultDirBtn = WidgetTheme.MakeTacticalButton("Open Logs & Vault Folder", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(11, 4, 11, 4));
            openVaultDirBtn.Margin = new Thickness(0, 0, 0, 4);
            openVaultDirBtn.ToolTip = "Open local WinSecurePC logs & PQC checkpoint directory in File Explorer";
            openVaultDirBtn.Click += delegate
            {
                string dir = System.IO.Path.Combine(_baseDir, "logs");
                if (!Directory.Exists(dir)) dir = _baseDir;
                OpenExternalUrl(dir);
            };
            linkRow.Children.Add(openVaultDirBtn);
            heroText.Children.Add(linkRow);

            _aboutPqcVerifyBannerText = WidgetTheme.MakeSingleLineText("", 10.6, FontWeights.SemiBold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            _aboutPqcVerifyBanner = new Border
            {
                Background = new SolidColorBrush(Color.FromArgb(26, 16, 185, 129)),
                BorderBrush = WidgetTheme.BrushEmerald,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(9, 4, 9, 4),
                Margin = new Thickness(0, 4, 0, 0),
                Visibility = Visibility.Collapsed,
                Child = _aboutPqcVerifyBannerText
            };
            heroText.Children.Add(_aboutPqcVerifyBanner);

            Grid.SetColumn(heroText, 1);
            heroGrid.Children.Add(heroText);
            heroCard.Child = heroGrid;
            root.Children.Add(heroCard);

            // =====================================================================
            // 2. INSTALLATION, STORAGE & RELEASE TELEMETRY (Open 6-Col Ribbon + GitHub Strip)
            // =====================================================================
            Border secTelemetryHdr = new Border
            {
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(2, 0, 2, 5),
                Margin = new Thickness(0, 0, 0, 6)
            };
            Grid secTelHdrGrid = new Grid();
            secTelHdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            secTelHdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock secTelTitle = WidgetTheme.MakeSingleLineText(
                "INSTALLATION, STORAGE & RELEASE TELEMETRY",
                10.4,
                FontWeights.Bold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            Grid.SetColumn(secTelTitle, 0);
            secTelHdrGrid.Children.Add(secTelTitle);

            Button refreshAboutBtn = WidgetTheme.MakeTacticalButton("↻ Refresh Telemetry", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            refreshAboutBtn.MinHeight = 22;
            refreshAboutBtn.Click += delegate
            {
                RefreshUiFromBackend();
                SetFooterNotice("Refreshed installation, PQC vault & log storage telemetry.");
            };
            Grid.SetColumn(refreshAboutBtn, 1);
            secTelHdrGrid.Children.Add(refreshAboutBtn);
            secTelemetryHdr.Child = secTelHdrGrid;
            root.Children.Add(secTelemetryHdr);

            Grid statRibbon = new Grid { Margin = new Thickness(0, 2, 0, 9) };
            for (int c = 0; c < 6; c++)
            {
                statRibbon.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            }

            AddAboutStatRibbonCell(statRibbon, 0, "PQC VAULT & CHAIN", "ML-KEM · ML-DSA", "Initializing…", WidgetTheme.BrushEmerald, true, out _aboutStatPqcVal, out _aboutStatPqcSub);
            AddAboutStatRibbonCell(statRibbon, 1, "FORENSIC LOG ARCHIVE", "0 B", "7 streams · 0 .gz archives", WidgetTheme.BrushCyan, true, out _aboutStatLogsVal, out _aboutStatLogsSub);
            AddAboutStatRibbonCell(statRibbon, 2, "INITIAL INSTALL DATE", "—", "Local deployment", WidgetTheme.BrushTextPrimary, true, out _aboutStatInstallVal, out _aboutStatInstallSub);
            AddAboutStatRibbonCell(statRibbon, 3, "LAST SYSTEM UPDATE", "—", "v" + AppConstants.Version, WidgetTheme.BrushEmerald, true, out _aboutStatUpdateVal, out _aboutStatUpdateSub);
            AddAboutStatRibbonCell(statRibbon, 4, "OPERATING SYSTEM & WFP", "Windows x64", "Kernel WFP Active", WidgetTheme.BrushTextPrimary, true, out _aboutStatOsVal, out _aboutStatOsSub);
            AddAboutStatRibbonCell(statRibbon, 5, "ACTIVE POLICY & VAULT", "239 Countries", "FVEY + Vault Active", WidgetTheme.BrushCyan, false, out _aboutStatVaultVal, out _aboutStatVaultSub);
            root.Children.Add(statRibbon);

            // Slim Inline GitHub Release Check Strip (Strictly On-Demand Click Only — Zero Auto Background Traffic)
            Border ghStrip = new Border
            {
                Background = new SolidColorBrush(Color.FromArgb(120, 11, 17, 28)),
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 1, 0, 1),
                Padding = new Thickness(10, 5, 10, 5),
                Margin = new Thickness(0, 0, 0, 10)
            };
            Grid ghGrid = new Grid();
            ghGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            ghGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            ghGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            ghGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _aboutGhBadgeText = WidgetTheme.MakeSingleLineText("LOCAL OFFLINE", 9.6, FontWeights.Bold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            _aboutGhBadgeBorder = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(9),
                Padding = new Thickness(8, 1.5, 8, 1.5),
                Margin = new Thickness(0, 0, 10, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = _aboutGhBadgeText
            };
            Grid.SetColumn(_aboutGhBadgeBorder, 0);
            ghGrid.Children.Add(_aboutGhBadgeBorder);

            _aboutGhDetailText = WidgetTheme.MakeSingleLineText(
                "Installed: v" + AppConstants.Version + "  ·  GitHub: —  ·  On-demand release check against CROWInnovations/WinSecurePC over TLS 1.2+ (never auto-polls)",
                10.8,
                FontWeights.Normal,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            Grid.SetColumn(_aboutGhDetailText, 1);
            ghGrid.Children.Add(_aboutGhDetailText);

            _aboutGhCheckBtn = WidgetTheme.MakeTacticalButton("Check GitHub", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(9, 2.5, 9, 2.5));
            _aboutGhCheckBtn.MinHeight = 22;
            _aboutGhCheckBtn.Margin = new Thickness(10, 0, 6, 0);
            _aboutGhCheckBtn.Click += delegate { CheckGitHubLatestReleaseOnDemand(); };
            Grid.SetColumn(_aboutGhCheckBtn, 2);
            ghGrid.Children.Add(_aboutGhCheckBtn);

            Button ghReleasesBtn = WidgetTheme.MakeTacticalButton("Releases ↗", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(9, 2.5, 9, 2.5));
            ghReleasesBtn.MinHeight = 22;
            ghReleasesBtn.Click += delegate { OpenExternalUrl("https://github.com/CROWInnovations/WinSecurePC/releases"); };
            Grid.SetColumn(ghReleasesBtn, 3);
            ghGrid.Children.Add(ghReleasesBtn);

            ghStrip.Child = ghGrid;
            root.Children.Add(ghStrip);

            // =====================================================================
            // 2B. NETWORK INTERFACES, MAC, IP & CONNECTION SPEED INVENTORY
            // =====================================================================
            Border nicsHdr = new Border
            {
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(2, 0, 2, 5),
                Margin = new Thickness(0, 0, 0, 6)
            };
            Grid nicsHdrGrid = new Grid();
            nicsHdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            nicsHdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock nicsTitle = WidgetTheme.MakeSingleLineText(
                "NETWORK INTERFACES  ·  MAC ADDRESS, IP & CONNECTION SPEED INVENTORY",
                10.4,
                FontWeights.Bold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            Grid.SetColumn(nicsTitle, 0);
            nicsHdrGrid.Children.Add(nicsTitle);

            StackPanel nicsRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _aboutInterfacesSummaryBadge = WidgetTheme.MakeSingleLineText(
                "Double-click any interface row to inspect its Forensic Data Transfer History",
                10.0,
                FontWeights.SemiBold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            _aboutInterfacesSummaryBadge.Margin = new Thickness(0, 0, 8, 0);
            nicsRight.Children.Add(_aboutInterfacesSummaryBadge);
            nicsRight.Children.Add(WidgetTheme.MakeEditColumnsButton(delegate { return _aboutInterfacesGrid; }, SetFooterNotice, new Thickness(7, 2, 7, 2)));
            Grid.SetColumn(nicsRight, 1);
            nicsHdrGrid.Children.Add(nicsRight);
            nicsHdr.Child = nicsHdrGrid;
            root.Children.Add(nicsHdr);

            Border nicsTableCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Margin = new Thickness(0, 0, 0, 10),
                Padding = new Thickness(0)
            };
            _aboutInterfacesGrid = new DataGrid
            {
                BorderThickness = new Thickness(0),
                MaxHeight = 205
            };
            RegisterSortableAutoGrid(_aboutInterfacesGrid);
            _aboutInterfacesGrid.Columns.Add(WidgetTheme.MakeAutoCol("Status", "StatusBadge", true, 108, 155));
            _aboutInterfacesGrid.Columns.Add(WidgetTheme.MakeAutoCol("Interface", "Name", false, 88, 175));
            _aboutInterfacesGrid.Columns.Add(WidgetTheme.MakeAutoCol("Type", "ConnectionType", false, 78, 130));
            _aboutInterfacesGrid.Columns.Add(WidgetTheme.MakeAutoCol("IP Address", "IpDisplay", true, 105, 165));
            _aboutInterfacesGrid.Columns.Add(WidgetTheme.MakeAutoCol("MAC Address", "MacAddress", true, 134, 175));
            _aboutInterfacesGrid.Columns.Add(WidgetTheme.MakeAutoCol("Link Speed", "SpeedDisplay", true, 82, 130));
            _aboutInterfacesGrid.Columns.Add(WidgetTheme.MakeAutoCol("Live Throughput", "LiveThroughputText", true, 135, 215));
            _aboutInterfacesGrid.Columns.Add(WidgetTheme.MakeRightAutoCol("Total Transferred", "TotalBytesText", "TotalBytes", 108, 160));
            _aboutInterfacesGrid.Columns.Add(WidgetTheme.MakeAutoCol("Firewall", "FirewallDisplay", true, 88, 135));
            _aboutInterfacesGrid.Columns.Add(WidgetTheme.MakeStarCol("Hardware Adapter", "Description", false, 160));
            WidgetTheme.RegisterTableColumnManager(_aboutInterfacesGrid, "main.about_nics");
            _aboutInterfacesGrid.MouseDoubleClick += delegate(object sender, MouseButtonEventArgs e)
            {
                if (ForensicContextMenuBuilder.IsInteractiveButtonOrColumnHeader(e.OriginalSource as DependencyObject)) return;
                if (!IsLicenseTierAllowedInUi(2)) return;
                NetworkInterfaceDetailInfo selNic = _aboutInterfacesGrid.SelectedItem as NetworkInterfaceDetailInfo;
                if (selNic != null && !string.IsNullOrEmpty(selNic.Name))
                {
                    OpenForensicDataTransferHistoryForInterface(selNic.Name);
                }
            };
            AttachAboutInterfacesGridContextMenu(_aboutInterfacesGrid);
            nicsTableCard.Child = _aboutInterfacesGrid;
            root.Children.Add(nicsTableCard);

            // =====================================================================
            // 3. CORE DEFENSE ARCHITECTURE (Sleek 2-Column Editorial Matrix — Zero Boxy Cards)
            // =====================================================================
            Border archHdr = new Border
            {
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(2, 0, 2, 5),
                Margin = new Thickness(0, 0, 0, 4)
            };
            archHdr.Child = WidgetTheme.MakeSingleLineText(
                "CORE DEFENSE ARCHITECTURE",
                10.4,
                FontWeights.Bold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            root.Children.Add(archHdr);

            Grid archGrid = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            archGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            archGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(24) });
            archGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            archGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            archGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            archGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            AddAboutArchitectureItem(archGrid, 0, 0, "🛡", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim,
                "Kernel WFP & GeoIP Perimeter", "239 Countries · FVEY Policy",
                "Atomic kernel-mode IPv4/IPv6 supernet & TLD filtering with anti-lockout guards and 15-minute temporary exemptions.", true);

            AddAboutArchitectureItem(archGrid, 0, 2, "⚡", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim,
                "Live Socket & TLS X.509 DPI", "OpenSSL · Wire-Speed Attribution",
                "Sub-second TCP/UDP process & service attribution with local X.509 certificate chain and CA jurisdiction inspection.", true);

            AddAboutArchitectureItem(archGrid, 1, 0, "⬡", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim,
                "Network Traffic Analysis", "PE SHA-256 · Registry · Web Frames",
                "Interactive collapsible flow graph correlating PID/PPID trees, Windows services, registry persistence, and browser ad-frames.", true);

            AddAboutArchitectureItem(archGrid, 1, 2, "◈", WidgetTheme.BrushAmber, WidgetTheme.BrushAmberDim,
                "Local System Analysis", "RDP 3389 · OpenSSH 22 · UAC 4672",
                "Tiered, Waterfall, and Orbiting maps tracking remote sessions, KVM console logons, and privilege token switches.", true);

            AddAboutArchitectureItem(archGrid, 2, 0, "⌕", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim,
                "Blue Team Scanner & GZip Logs", "7 Streams · Transparent .gz Search",
                "Persistent buffered log streams with automatic loopback noise suppression, proactive .gz rollover, and instant historical search.", false);

            AddAboutArchitectureItem(archGrid, 2, 2, "🔒", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim,
                "CNSA 2.0 PQC Vault & Admin Guard", "ML-KEM-1024 · ML-DSA-87 · SLH-DSA-256f",
                "Hybrid ML-KEM-1024 + DPAPI vault wrapping, Dual-PQC SHA-512 hash-chained checkpoints, and .bak self-healing.", false);

            root.Children.Add(archGrid);

            // =====================================================================
            // 4. SLIM EXECUTIVE SIGNATURE & LICENSE FOOTER
            // =====================================================================
            Border sigFooter = new Border
            {
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(4, 9, 4, 4)
            };
            Grid sigGrid = new Grid();
            sigGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            sigGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock sigLeft = WidgetTheme.MakeSingleLineText(
                "100% Local Offline Engine  ·  Windows Updates Uninterrupted  ·  CNSA 2.0 Post-Quantum Vault Active",
                10.8,
                FontWeights.SemiBold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontUi);
            Grid.SetColumn(sigLeft, 0);
            sigGrid.Children.Add(sigLeft);

            TextBlock sigRight = WidgetTheme.MakeSingleLineText(
                "CROW Innovations Non-Commercial License  ·  github.com/CROWInnovations",
                10.4,
                FontWeights.Normal,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontMono);
            sigRight.Margin = new Thickness(12, 0, 0, 0);
            Grid.SetColumn(sigRight, 1);
            sigGrid.Children.Add(sigRight);

            sigFooter.Child = sigGrid;
            root.Children.Add(sigFooter);

            sv.Content = root;
            host.Children.Add(sv);
            return host;
        }

        private static void AddAboutStatRibbonCell(
            Grid ribbon,
            int col,
            string label,
            string initialVal,
            string initialSub,
            Brush valBrush,
            bool rightDivider,
            out TextBlock valBlock,
            out TextBlock subBlock)
        {
            Border cell = new Border
            {
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, rightDivider ? 1 : 0, 0),
                Padding = new Thickness(col == 0 ? 4 : 11, 3, 10, 3)
            };
            StackPanel sp = new StackPanel();
            sp.Children.Add(WidgetTheme.MakeSingleLineText(label, 9.2, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono));

            valBlock = WidgetTheme.MakeSingleLineText(initialVal, 13.0, FontWeights.Bold, valBrush, WidgetTheme.FontMono);
            valBlock.Margin = new Thickness(0, 2, 0, 1);
            sp.Children.Add(valBlock);

            subBlock = WidgetTheme.MakeSingleLineText(initialSub, 10.0, FontWeights.Normal, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            sp.Children.Add(subBlock);

            cell.Child = sp;
            Grid.SetColumn(cell, col);
            ribbon.Children.Add(cell);
        }

        private static void AddAboutArchitectureItem(
            Grid grid,
            int row,
            int col,
            string glyph,
            Brush accent,
            Brush accentDim,
            string title,
            string techTag,
            string summary,
            bool bottomBorder)
        {
            Border rowHost = new Border
            {
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, 0, bottomBorder ? 1 : 0),
                Padding = new Thickness(2, 7, 4, 7)
            };

            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            Border iconCircle = new Border
            {
                Width = 30,
                Height = 30,
                CornerRadius = new CornerRadius(15),
                Background = accentDim,
                BorderBrush = accent,
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 1, 12, 0),
                VerticalAlignment = VerticalAlignment.Top
            };
            TextBlock icTxt = WidgetTheme.MakeSingleLineText(glyph, 13.5, FontWeights.Bold, accent, WidgetTheme.FontUi);
            icTxt.HorizontalAlignment = HorizontalAlignment.Center;
            icTxt.VerticalAlignment = VerticalAlignment.Center;
            iconCircle.Child = icTxt;
            Grid.SetColumn(iconCircle, 0);
            g.Children.Add(iconCircle);

            StackPanel body = new StackPanel();
            Grid hdrLine = new Grid { Margin = new Thickness(0, 0, 0, 3) };
            hdrLine.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdrLine.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock titleTxt = WidgetTheme.MakeSingleLineText(title, 12.2, FontWeights.Bold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi);
            Grid.SetColumn(titleTxt, 0);
            hdrLine.Children.Add(titleTxt);

            TextBlock tagTxt = WidgetTheme.MakeSingleLineText(techTag, 9.8, FontWeights.SemiBold, accent, WidgetTheme.FontMono);
            tagTxt.Margin = new Thickness(8, 0, 0, 0);
            tagTxt.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(tagTxt, 1);
            hdrLine.Children.Add(tagTxt);
            body.Children.Add(hdrLine);

            body.Children.Add(new TextBlock
            {
                Text = summary,
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.3,
                Foreground = WidgetTheme.BrushTextSecondary,
                TextWrapping = TextWrapping.Wrap,
                LineHeight = 15.8
            });

            Grid.SetColumn(body, 1);
            g.Children.Add(body);
            rowHost.Child = g;

            Grid.SetRow(rowHost, row);
            Grid.SetColumn(rowHost, col);
            grid.Children.Add(rowHost);
        }

        private static Border MakeAboutPillBadge(string text, Brush fg, Brush bg)
        {
            return new Border
            {
                Background = bg,
                BorderBrush = fg,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(8, 2, 8, 2),
                Margin = new Thickness(0, 0, 6, 3),
                Child = WidgetTheme.MakeSingleLineText(text, 9.5, FontWeights.Bold, fg, WidgetTheme.FontMono)
            };
        }

        private void RunLivePqcVaultVerification()
        {
            SetFooterNotice("Verifying CNSA 2.0 Post-Quantum Vault DEK envelope & SHA-512 Dual-PQC signature chain...");
            SendBackendCommandAsync(
                new IpcRequest { Command = "VERIFY_PQC_VAULT" },
                delegate(IpcResponse r)
                {
                    if (r != null && r.Snapshot != null)
                    {
                        _lastSnapshot = r.Snapshot;
                        ApplySnapshotToUi();
                    }
                    bool ok = r != null && r.Ok;
                    string msg = (r != null && !string.IsNullOrEmpty(r.Message))
                        ? r.Message
                        : (ok ? "PQC Vault & Chain Verified." : "PQC Vault verification unavailable.");
                    if (_aboutPqcVerifyBanner != null && _aboutPqcVerifyBannerText != null)
                    {
                        _aboutPqcVerifyBannerText.Text = (ok ? "✓ " : "⚠ ") + msg;
                        _aboutPqcVerifyBannerText.Foreground = ok ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCrimsonBright;
                        _aboutPqcVerifyBanner.BorderBrush = ok ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCrimson;
                        _aboutPqcVerifyBanner.Background = ok
                            ? new SolidColorBrush(Color.FromArgb(26, 16, 185, 129))
                            : new SolidColorBrush(Color.FromArgb(26, 244, 63, 94));
                        _aboutPqcVerifyBanner.Visibility = Visibility.Visible;
                    }
                    SetFooterNotice(msg);
                });
        }

        private void CheckGitHubLatestReleaseOnDemand()
        {
            if (System.Threading.Interlocked.Exchange(ref _ghCheckInFlight, 1) == 1) return;
            if (_aboutGhBadgeText != null)
            {
                _aboutGhBadgeText.Text = "CHECKING…";
                _aboutGhBadgeText.Foreground = WidgetTheme.BrushCyan;
            }
            if (_aboutGhDetailText != null)
            {
                _aboutGhDetailText.Text = "Querying api.github.com/repos/CROWInnovations/WinSecurePC over TLS 1.2+...";
            }

            System.Threading.ThreadPool.QueueUserWorkItem(delegate
            {
                string remoteVer = null;
                string errMsg = null;
                try
                {
                    ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                    remoteVer = TryFetchGitHubTag("https://api.github.com/repos/CROWInnovations/WinSecurePC/releases/latest", "tag_name");
                    if (string.IsNullOrEmpty(remoteVer))
                    {
                        remoteVer = TryFetchGitHubTag("https://api.github.com/repos/CROWInnovations/WinSecurePC/tags?per_page=1", "name");
                    }
                }
                catch (Exception ex)
                {
                    errMsg = ex.Message;
                }
                finally
                {
                    System.Threading.Interlocked.Exchange(ref _ghCheckInFlight, 0);
                }

                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_forceExit || _aboutGhBadgeText == null || _aboutGhDetailText == null) return;
                    if (!string.IsNullOrEmpty(remoteVer))
                    {
                        string cleanRemote = remoteVer.Trim().TrimStart('v', 'V');
                        int cmp = CompareSemverStrings(AppConstants.Version, cleanRemote);
                        if (cmp >= 0)
                        {
                            _aboutGhBadgeText.Text = "UP TO DATE";
                            _aboutGhBadgeText.Foreground = WidgetTheme.BrushEmerald;
                            _aboutGhBadgeBorder.BorderBrush = WidgetTheme.BrushEmerald;
                            _aboutGhBadgeBorder.Background = WidgetTheme.BrushEmeraldDim;
                            _aboutGhDetailText.Text = string.Format(
                                "Installed: v{0}  ·  GitHub Latest: v{1}  ·  Local build is current or ahead of published release",
                                AppConstants.Version, cleanRemote);
                        }
                        else
                        {
                            _aboutGhBadgeText.Text = "UPDATE AVAILABLE";
                            _aboutGhBadgeText.Foreground = WidgetTheme.BrushAmberBright;
                            _aboutGhBadgeBorder.BorderBrush = WidgetTheme.BrushAmber;
                            _aboutGhBadgeBorder.Background = WidgetTheme.BrushAmberDim;
                            _aboutGhDetailText.Text = string.Format(
                                "Installed: v{0}  ·  GitHub Latest: v{1}  ·  A newer release is available on GitHub",
                                AppConstants.Version, cleanRemote);
                        }
                        SetFooterNotice("GitHub release check completed: Installed v" + AppConstants.Version + " vs GitHub v" + cleanRemote + ".");
                    }
                    else
                    {
                        _aboutGhBadgeText.Text = "OFFLINE / PRIVATE";
                        _aboutGhBadgeText.Foreground = WidgetTheme.BrushAmberBright;
                        _aboutGhBadgeBorder.BorderBrush = WidgetTheme.BrushAmber;
                        _aboutGhBadgeBorder.Background = WidgetTheme.BrushCardAltBg;
                        _aboutGhDetailText.Text = "Installed: v" + AppConstants.Version + "  ·  No public GitHub release tag returned (" + (errMsg ?? "HTTP/Repo check") + ")";
                    }
                }));
            });
        }

        private static string TryFetchGitHubTag(string apiUrl, string jsonKey)
        {
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(apiUrl);
                req.Method = "GET";
                req.AllowAutoRedirect = false;
                req.UserAgent = "WinSecurePC/" + AppConstants.Version;
                req.Accept = "application/vnd.github+json";
                req.Timeout = 6000;
                req.ReadWriteTimeout = 6000;
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                using (Stream st = resp.GetResponseStream())
                {
                    if (st == null) return null;
                    string body = InputSecurityGuard.ReadBoundedUtf8Stream(st, 262144);
                    Match m = Regex.Match(body ?? "", "\"" + Regex.Escape(jsonKey) + "\"\\s*:\\s*\"([^\"]+)\"");
                    if (m.Success) return m.Groups[1].Value;
                }
            }
            catch
            {
            }
            return null;
        }

        private static int CompareSemverStrings(string localVer, string remoteVer)
        {
            string[] a = (localVer ?? "0.0.0").Split('.');
            string[] b = (remoteVer ?? "0.0.0").Split('.');
            int len = Math.Max(a.Length, b.Length);
            for (int i = 0; i < len; i++)
            {
                int va = 0, vb = 0;
                if (i < a.Length) int.TryParse(a[i], out va);
                if (i < b.Length) int.TryParse(b[i], out vb);
                if (va != vb) return va.CompareTo(vb);
            }
            return 0;
        }

        private void ApplyAboutTelemetryFromSnapshot(TelemetrySnapshot s)
        {
            if (s == null || _aboutStatPqcVal == null) return;

            PqcVaultStatusInfo pqc = s.PqcStatus ?? new PqcVaultStatusInfo();
            AboutSystemMetaInfo meta = s.AboutMeta ?? new AboutSystemMetaInfo();

            bool cnsa = pqc.Cnsa20Compliant;
            if (_aboutPqcCalloutTierText != null)
            {
                _aboutPqcCalloutTierText.Text = cnsa
                    ? (pqc.PqcTier + " · FIPS 203/204/205")
                    : (pqc.PqcTier + " · DPAPI + SHA-512");
                _aboutPqcCalloutTierText.Foreground = cnsa ? WidgetTheme.BrushCyan : WidgetTheme.BrushAmberBright;
            }

            _aboutStatPqcVal.Text = cnsa ? "ML-KEM · ML-DSA" : "DPAPI · RSA-4096";
            _aboutStatPqcVal.Foreground = pqc.VaultVerified ? WidgetTheme.BrushEmerald : WidgetTheme.BrushAmberBright;
            _aboutStatPqcSub.Text = string.Format(
                "{0} ckpt{1} · {2}",
                pqc.CheckpointsCount,
                pqc.CheckpointsCount == 1 ? "" : "s",
                pqc.SecondarySignatureAlgorithm ?? "SLH-DSA-256f");

            _aboutStatLogsVal.Text = string.IsNullOrEmpty(meta.LogsSizeFormatted) ? "0 B" : meta.LogsSizeFormatted;
            _aboutStatLogsSub.Text = string.IsNullOrEmpty(meta.LogsDetailText) ? "7 streams · 0 .gz archives" : meta.LogsDetailText;

            _aboutStatInstallVal.Text = string.IsNullOrEmpty(meta.InstallDateShort) ? "—" : meta.InstallDateShort;
            _aboutStatInstallSub.Text = string.IsNullOrEmpty(meta.InstallDateDetail) ? "Local deployment" : meta.InstallDateDetail;

            _aboutStatUpdateVal.Text = string.IsNullOrEmpty(meta.LastUpdateShort) ? "—" : meta.LastUpdateShort;
            _aboutStatUpdateSub.Text = string.IsNullOrEmpty(meta.LastUpdateDetail) ? ("v" + AppConstants.Version) : meta.LastUpdateDetail;

            _aboutStatOsVal.Text = string.IsNullOrEmpty(meta.HostOsDisplay) ? "Windows x64" : meta.HostOsDisplay;
            _aboutStatOsSub.Text = string.IsNullOrEmpty(meta.HostBuildDetail) ? "Kernel WFP Active" : meta.HostBuildDetail;

            int allowCnt = (s.Policy != null && s.Policy.Allowlist != null) ? s.Policy.Allowlist.Count : 0;
            int muteCnt = (s.Policy != null && s.Policy.IgnoredRules != null) ? s.Policy.IgnoredRules.Count : 0;
            _aboutStatVaultVal.Text = !string.IsNullOrEmpty(pqc.DekFingerprintShort) && pqc.DekFingerprintShort != "—"
                ? ("Key " + pqc.DekFingerprintShort.Substring(0, Math.Min(10, pqc.DekFingerprintShort.Length)) + "…")
                : (s.GeoIpCountriesCount + " Countries");
            _aboutStatVaultSub.Text = string.Format("{0} Allow · {1} Muted · {2} Sealed", allowCnt, muteCnt, pqc.SealedArtifactsCount);

            if (_aboutInterfacesGrid != null)
            {
                List<NetworkInterfaceDetailInfo> nics = BuildEffectiveInterfaceList(s);
                _aboutInterfacesGrid.ItemsSource = nics;
                if (_aboutInterfacesSummaryBadge != null)
                {
                    int upCnt = 0;
                    for (int i = 0; i < nics.Count; i++)
                    {
                        if (nics[i] != null && nics[i].IsUp) upCnt++;
                    }
                    _aboutInterfacesSummaryBadge.Text = IsLicenseTierAllowedInUi(2)
                        ? string.Format("{0} Interface{1} ({2} Active) · Double-click any row to open Interface Forensics",
                            nics.Count, nics.Count == 1 ? "" : "s", upCnt)
                        : string.Format("{0} Interface{1} ({2} Active)",
                            nics.Count, nics.Count == 1 ? "" : "s", upCnt);
                }
            }
        }

        private static void OpenExternalUrl(string url)
        {
            try
            {
                if (!InputSecurityGuard.IsSafeHttpsUrl(url, null)) return;
                Process.Start(new ProcessStartInfo
                {
                    FileName = url.Trim(),
                    UseShellExecute = true
                });
            }
            catch { }
        }

        private CheckBox MakeDefaultPolicyCheckBox(string label, string regionKey)
        {
            CheckBox cb = WidgetTheme.MakeColoredCheckBox(
                label,
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushTextPrimary);
            cb.Click += delegate
            {
                if (_suppressCheckEvents) return;
                bool isChecked = cb.IsChecked == true;
                SendMutatingCommandWithAdminPrompt(
                    string.Format("Change default {0} policy -> {1}", regionKey, isChecked ? "BLOCKING" : "DISABLED"),
                    new IpcRequest
                    {
                        Command = "SET_REGION",
                        Key = regionKey,
                        BoolFlag = isChecked
                    },
                    delegate(IpcResponse r)
                    {
                        if (r != null && r.Snapshot != null) _lastSnapshot = r.Snapshot;
                        ApplySnapshotToUi();
                        SetFooterNotice(string.Format("Updated {0} block rule -> {1}", regionKey, isChecked ? "BLOCKING" : "TRACKING ONLY"));
                    },
                    delegate
                    {
                        ApplySnapshotToUi();
                    });
            };
            return cb;
        }

        private void OnToggleSelectedCountryClicked(object sender, RoutedEventArgs e)
        {
            CountryPolicyRow row = _countryGrid.SelectedItem as CountryPolicyRow;
            if (row == null)
            {
                SetFooterNotice("Select a country row first to toggle its policy.");
                return;
            }
            bool newBlocked = !row.IsBlocked;
            string cName = row.Name;
            string cCode = row.Code;
            string cmd = row.IsCustomAdded ? "TOGGLE_CUSTOM_REGION" : "SET_COUNTRY";

            SendMutatingCommandWithAdminPrompt(
                string.Format("Set {0} ({1}) -> {2}", cName, cCode, newBlocked ? "BLOCKED" : "TRACKED ONLY"),
                new IpcRequest
                {
                    Command = cmd,
                    Key = cCode,
                    BoolFlag = newBlocked
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.Snapshot != null) _lastSnapshot = r.Snapshot;
                    ApplySnapshotToUi();
                    SetFooterNotice(string.Format("{0} ({1}) set to {2}.", cName, cCode, newBlocked ? "BLOCKED" : "TRACKED ONLY"));
                },
                null);
        }

        private void AllowFromSelectedLive(string kind, int minutes)
        {
            ConnectionRecord sel = _liveGrid.SelectedItem as ConnectionRecord;
            if (sel == null)
            {
                SetFooterNotice("Select a connection row first.");
                return;
            }
            string val = kind == "Process" ? (!string.IsNullOrEmpty(sel.ProcessPath) ? sel.ProcessPath : sel.ProcessDisplay) : sel.RemoteIp;
            AddAllowEntry(kind, val, minutes, "Added from Live Connections");
        }

        private void AllowFromSelectedBlocked(string kind, int minutes)
        {
            List<object> rows = CollectCheckedOrSelectedGridRows(_blockedGrid);
            if (rows.Count == 0)
            {
                SetFooterNotice("Check or select a blocked event row first.");
                return;
            }
            if (rows.Count == 1)
            {
                FirewallEventRecord sel = rows[0] as FirewallEventRecord;
                if (sel == null) return;
                string val;
                if (kind == "Process") val = !string.IsNullOrEmpty(sel.ProcessPath) ? sel.ProcessPath : sel.ProcessDisplay;
                else if (kind == "Domain") val = sel.Domain;
                else val = sel.RemoteIp;

                if (string.IsNullOrEmpty(val) || val == "—")
                {
                    SetFooterNotice("Selected row does not carry a valid " + kind + " value.");
                    return;
                }
                AddAllowEntry(kind, val, minutes, "Allowed from Blocked feed");
                ClearAllBlockedRows();
                return;
            }

            List<IpcRequest> reqs = new List<IpcRequest>();
            HashSet<string> dedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < rows.Count; i++)
            {
                FirewallEventRecord ev = rows[i] as FirewallEventRecord;
                if (ev == null) continue;
                string val;
                if (kind == "Process") val = !string.IsNullOrEmpty(ev.ProcessPath) ? ev.ProcessPath : ev.ProcessDisplay;
                else if (kind == "Domain") val = ev.Domain;
                else val = ev.RemoteIp;
                if (string.IsNullOrEmpty(val) || val == "—" || !dedup.Add(val)) continue;
                reqs.Add(new IpcRequest
                {
                    Command = "ADD_ALLOW",
                    Key = kind,
                    Value = val,
                    Minutes = minutes,
                    Extra = "Allowed from Blocked feed"
                });
            }
            if (reqs.Count == 0)
            {
                SetFooterNotice("Checked row(s) do not carry valid " + kind + " values.");
                return;
            }
            SendBatchMutatingCommandsWithSingleAdminPrompt(
                string.Format("Add {0} allowlist rule(s) ({1})", reqs.Count, kind),
                reqs,
                delegate(IpcResponse lastResp, int okCount)
                {
                    ClearAllBlockedRows();
                    if (lastResp != null && lastResp.Snapshot != null) _lastSnapshot = lastResp.Snapshot;
                    ApplySnapshotToUi();
                    SetFooterNotice(string.Format("Added {0} of {1} checked {2} allowlist rule(s).", okCount, reqs.Count, kind));
                });
        }

        private static void RebuildSelectorLabel(Button btn, string label)
        {
            if (btn == null) return;
            btn.Content = label ?? "";
            Button fresh = WidgetTheme.MakeTacticalButton(label, btn.Foreground, btn.Background, btn.BorderBrush, btn.Padding);
            btn.Template = fresh.Template;
        }

        private void OnManualAddAllowClicked(object sender, RoutedEventArgs e)
        {
            string val = (_allowValueBox.Text ?? "").Trim();
            if (string.IsNullOrEmpty(val))
            {
                SetFooterNotice("Enter an IP, CIDR, IP Range, Domain, or Process name/path to exempt.");
                return;
            }
            string kind = AllowKinds[_allowKindIdx];
            string normKind;
            string normVal;
            string allowErr;
            if (!NetworkRuleMatcher.ValidateAllowlistEntryInput(kind, val, out normKind, out normVal, out allowErr))
            {
                SetFooterNotice("Allowlist rejected: " + allowErr);
                return;
            }
            int mins = _allowDurationIdx == 0 ? 15 : 0;
            _allowValueBox.Text = "";
            AddAllowEntry(normKind, normVal, mins, "Manual operator exemption");
        }

        private void AddAllowEntry(string kind, string val, int minutes, string note)
        {
            SendMutatingCommandWithAdminPrompt(
                string.Format("Allowlist {0}: {1}", kind, val),
                new IpcRequest
                {
                    Command = "ADD_ALLOW",
                    Key = kind,
                    Value = val,
                    Extra = note,
                    Minutes = minutes
                },
                delegate(IpcResponse r)
                {
                    if (r != null && r.Snapshot != null) _lastSnapshot = r.Snapshot;
                    ApplySnapshotToUi();
                    SetFooterNotice(string.Format("Allowlisted {0}: {1} ({2})", kind, val, minutes > 0 ? (minutes + "m") : "Permanent"));
                },
                null);
        }

        private void OnRemoveAllowClicked(object sender, RoutedEventArgs e)
        {
            AllowlistRow sel = _allowGrid.SelectedItem as AllowlistRow;
            if (sel == null)
            {
                SetFooterNotice("Select a rule row first to remove.");
                return;
            }
            string selId = sel.Id;
            string selKind = sel.Kind;
            string selVal = sel.Value;

            SendMutatingCommandWithAdminPrompt(
                "Remove firewall/exemption rule: " + selVal,
                new IpcRequest { Command = "REMOVE_ALLOW", Key = selId },
                delegate(IpcResponse r)
                {
                    if (r != null && r.Snapshot != null) _lastSnapshot = r.Snapshot;
                    ApplySnapshotToUi();
                    if (r != null && r.NeedsElevation && selKind != null &&
                        (selKind.IndexOf("Ip", StringComparison.OrdinalIgnoreCase) >= 0 || selKind.IndexOf("Cidr", StringComparison.OrdinalIgnoreCase) >= 0))
                    {
                        RunElevatedFirewallHelperAsync("remove", selVal, null, null);
                    }
                    else
                    {
                        SetFooterNotice("Removed rule " + selVal);
                    }
                },
                null);
        }

        private void OnExportCsvClicked(object sender, RoutedEventArgs e)
        {
            SetFooterNotice("Exporting CSV audit log...");
            SendBackendCommandAsync(new IpcRequest { Command = "EXPORT_CSV" }, delegate(IpcResponse r)
            {
                if (r != null && r.Ok)
                {
                    SetFooterNotice("Exported CSV log: " + r.Message);
                }
            });
        }

        private static Brush GetDeckTabAccent(int tabIndex)
        {
            return SurfaceThemePalette.Resolve(SurfaceColorCatalog.GetMainTabSurfaceKey(tabIndex)).AccentForeground;
        }

        private static Brush GetDeckTabDimBackground(int tabIndex)
        {
            return SurfaceThemePalette.Resolve(SurfaceColorCatalog.GetMainTabSurfaceKey(tabIndex)).ActiveTabFillBrush;
        }

        private static void MoveButtonsIntoUnifiedPanel(StackPanel target, IList<Button> buttons, int[] customOrderOptional)
        {
            if (target == null || buttons == null) return;
            int len = customOrderOptional != null ? customOrderOptional.Length : buttons.Count;
            for (int k = 0; k < len; k++)
            {
                int idx = customOrderOptional != null ? customOrderOptional[k] : k;
                if (idx < 0 || idx >= buttons.Count) continue;
                Button b = buttons[idx];
                if (b == null) continue;
                Panel prevParent = b.Parent as Panel;
                if (prevParent != null && !ReferenceEquals(prevParent, target))
                {
                    prevParent.Children.Remove(b);
                }
                if (b.Parent == null)
                {
                    target.Children.Add(b);
                }
            }
        }

        private static TextBlock MakeSubTierChevronSeparator()
        {
            return new TextBlock
            {
                Text = "›",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 14.0,
                FontWeight = FontWeights.Bold,
                Foreground = WidgetTheme.BrushTextMuted,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(4, 0, 4, 5)
            };
        }

        private void AlignSubSubDropdownUnderActiveSubTab()
        {
            if (_subSubDropdownBorder == null ||
                _subSubDropdownBorder.Visibility != Visibility.Visible ||
                _unifiedTopSubTabsPanel == null ||
                _cardDeckFrontBorder == null)
            {
                return;
            }

            Button activeSubBtn = null;
            for (int i = 0; i < _unifiedTopSubTabsPanel.Children.Count; i++)
            {
                Button cand = _unifiedTopSubTabsPanel.Children[i] as Button;
                if (cand != null && cand.Visibility == Visibility.Visible && Equals(cand.Tag, "active"))
                {
                    activeSubBtn = cand;
                    break;
                }
            }

            try
            {
                _subSubDropdownBorder.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                double dropW = _subSubDropdownBorder.DesiredSize.Width;
                double hostW = _cardDeckFrontBorder.ActualWidth - 20.0;
                if (activeSubBtn != null &&
                    activeSubBtn.ActualWidth > 0 &&
                    hostW > 64.0 &&
                    dropW > 0 &&
                    PresentationSource.FromVisual(activeSubBtn) != null &&
                    PresentationSource.FromVisual(_cardDeckFrontBorder) != null)
                {
                    Point btnCenterInDeck = activeSubBtn.TranslatePoint(new Point(activeSubBtn.ActualWidth / 2.0, 0), _cardDeckFrontBorder);
                    double rawLeft = (btnCenterInDeck.X - 10.0) - (dropW / 2.0);
                    double maxLeft = Math.Max(0.0, hostW - dropW);
                    double clampedLeft = WidgetTheme.ClampSafe(rawLeft, 0.0, maxLeft);
                    _subSubDropdownBorder.HorizontalAlignment = HorizontalAlignment.Left;
                    _subSubDropdownBorder.Margin = new Thickness(clampedLeft, -8, 0, 8);
                    return;
                }
            }
            catch { }

            _subSubDropdownBorder.HorizontalAlignment = HorizontalAlignment.Center;
            _subSubDropdownBorder.Margin = new Thickness(0, -8, 0, 8);
        }

        private void SyncUnifiedTopSubTabsBar()
        {
            if (_unifiedTopSubTabsPanel == null) return;
            UiReentrancyGuard.ScopeToken subBarGuard;
            if (!UiReentrancyGuard.TryEnter("ui.main.sync_unified_subtabs", 2, out subBarGuard, _baseDir))
            {
                return;
            }
            using (subBarGuard)
            {
                SyncUnifiedTopSubTabsBarCore();
            }
        }

        private void SyncUnifiedTopSubTabsBarCore()
        {
            if (_unifiedTopSubTabsPanel == null) return;
            _unifiedTopSubTabsPanel.Children.Clear();
            if (_subSubDropdownPanel != null) _subSubDropdownPanel.Children.Clear();

            string connectedSurfaceKey = SurfaceColorCatalog.GetMainTabSurfaceKey(_activeTabIndex);
            string parentSubSurfaceKey = connectedSurfaceKey;

            if (_activeTabIndex == 5)
            {
                parentSubSurfaceKey = SurfaceColorCatalog.GetForensicsSubTabSurfaceKey(_trafficSubViewIndex);
                connectedSurfaceKey = (_trafficSubViewIndex == 3 && _forensicHeatmapsWorkspace != null)
                    ? SurfaceColorCatalog.GetHeatmapModeSurfaceKey(_forensicHeatmapsWorkspace.ActiveModeIndex)
                    : parentSubSurfaceKey;
                MoveButtonsIntoUnifiedPanel(_unifiedTopSubTabsPanel, _trafficSubTabBtns, null);
                if (_trafficSubViewIndex == 3 && _forensicHeatmapsWorkspace != null && _forensicHeatmapsWorkspace.ModeTabButtons != null && _subSubDropdownPanel != null)
                {
                    Button[] modeBtns = _forensicHeatmapsWorkspace.ModeTabButtons;
                    MoveButtonsIntoUnifiedPanel(_subSubDropdownPanel, modeBtns, null);
                    for (int m = 0; m < modeBtns.Length; m++)
                    {
                        if (modeBtns[m] == null) continue;
                        SurfaceThemePalette.StyleDropdownSubSubButton(
                            modeBtns[m],
                            SurfaceColorCatalog.GetHeatmapModeSurfaceKey(m),
                            m == _forensicHeatmapsWorkspace.ActiveModeIndex);
                    }
                }
            }
            else if (_activeTabIndex == 11 && _llmWorkspace != null && _llmWorkspace.SubTabButtons != null)
            {
                parentSubSurfaceKey = SurfaceColorCatalog.GetLlmSubTabSurfaceKey(_llmWorkspace.ActiveSubPageIndex);
                connectedSurfaceKey = (_llmWorkspace.ActiveSubPageIndex == 1)
                    ? _llmWorkspace.ActiveDecisionFilterSurfaceKey
                    : parentSubSurfaceKey;
                MoveButtonsIntoUnifiedPanel(_unifiedTopSubTabsPanel, _llmWorkspace.SubTabButtons, null);
                if (_llmWorkspace.ActiveSubPageIndex == 1 && _llmWorkspace.DecisionFilterButtons != null && _subSubDropdownPanel != null)
                {
                    Button[] decBtns = _llmWorkspace.DecisionFilterButtons;
                    MoveButtonsIntoUnifiedPanel(_subSubDropdownPanel, decBtns, null);
                    string activeDecKey = _llmWorkspace.ActiveDecisionFilterSurfaceKey;
                    for (int d = 0; d < decBtns.Length; d++)
                    {
                        if (decBtns[d] == null) continue;
                        string dKey = SurfaceColorCatalog.GetLlmDecisionSubSubSurfaceKey(d);
                        SurfaceThemePalette.StyleDropdownSubSubButton(
                            decBtns[d],
                            dKey,
                            string.Equals(dKey, activeDecKey, StringComparison.OrdinalIgnoreCase));
                    }
                }
            }
            else if (_activeTabIndex == 12 && _threatVaultWorkspace != null && _threatVaultWorkspace.SubTabButtons != null)
            {
                parentSubSurfaceKey = SurfaceColorCatalog.GetThreatVaultSubTabSurfaceKey(_threatVaultWorkspace.ActiveSubPageIndex);
                connectedSurfaceKey = parentSubSurfaceKey;
                MoveButtonsIntoUnifiedPanel(_unifiedTopSubTabsPanel, _threatVaultWorkspace.SubTabButtons, null);
            }
            else if (_activeTabIndex == 10 && _settingsWorkspace != null && _settingsWorkspace.SubTabButtons != null)
            {
                parentSubSurfaceKey = SurfaceColorCatalog.GetSettingsSubTabSurfaceKey(_settingsWorkspace.ActiveSubPageIndex);
                connectedSurfaceKey = (_settingsWorkspace.ActiveSubPageIndex == 4 && _settingsWorkspace.SurfaceColorsEditor != null)
                    ? _settingsWorkspace.SurfaceColorsEditor.ActiveCategorySurfaceKey
                    : parentSubSurfaceKey;
                MoveButtonsIntoUnifiedPanel(_unifiedTopSubTabsPanel, _settingsWorkspace.SubTabButtons, SettingsWorkspaceControl.VisualSubTabOrder);
                if (_settingsWorkspace.ActiveSubPageIndex == 4 &&
                    _settingsWorkspace.SurfaceColorsEditor != null &&
                    _settingsWorkspace.SurfaceColorsEditor.CategoryFilterButtons != null &&
                    _subSubDropdownPanel != null)
                {
                    Button[] catBtns = _settingsWorkspace.SurfaceColorsEditor.CategoryFilterButtons;
                    string[] catSurfKeys = new string[]
                    {
                        "sub.settings.colors",
                        "banner.main_tabs",
                        "page.live",
                        "sub.settings.display",
                        "sub.heatmap.world",
                        "menu.header"
                    };
                    string activeCatKey = _settingsWorkspace.SurfaceColorsEditor.ActiveCategorySurfaceKey;
                    MoveButtonsIntoUnifiedPanel(_subSubDropdownPanel, catBtns, null);
                    for (int ci = 0; ci < catBtns.Length && ci < catSurfKeys.Length; ci++)
                    {
                        if (catBtns[ci] == null) continue;
                        SurfaceThemePalette.StyleDropdownSubSubButton(
                            catBtns[ci],
                            catSurfKeys[ci],
                            string.Equals(catSurfKeys[ci], activeCatKey, StringComparison.OrdinalIgnoreCase) && Equals(catBtns[ci].Tag, "active"));
                    }
                }
            }

            SurfaceResolvedBrushes activePal = SurfaceThemePalette.Resolve(connectedSurfaceKey);
            SurfaceResolvedBrushes parentSubPal = SurfaceThemePalette.Resolve(parentSubSurfaceKey);

            if (_mainNavBarBorder != null)
            {
                SurfaceThemePalette.ApplyTabBannerStrip(_mainNavBarBorder, "banner.main_tabs");
            }
            if (_topSubNavBannerBorder != null)
            {
                SurfaceThemePalette.ApplyTabBannerStrip(_topSubNavBannerBorder, "banner.sub_tabs");
            }

            bool showSubSubDropdown = (_subSubDropdownPanel != null && _subSubDropdownPanel.Children.Count > 0);
            if (_subSubDropdownBorder != null)
            {
                if (showSubSubDropdown)
                {
                    for (int s = 0; s < _subSubDropdownPanel.Children.Count; s++)
                    {
                        Button sb = _subSubDropdownPanel.Children[s] as Button;
                        if (sb == null) continue;
                        sb.FontSize = 11.2;
                        sb.Padding = new Thickness(8, 3.5, 8, 3.5);
                        sb.MinHeight = 26;
                    }
                    SurfaceColorConfig subSubBannerCfg = UserDisplaySettings.Current.GetSurfaceColor("banner.subsub_tabs");
                    if (!SurfaceColorCatalog.IsAtDefault(subSubBannerCfg))
                    {
                        SurfaceResolvedBrushes subSubBannerPal = SurfaceThemePalette.Resolve("banner.subsub_tabs");
                        _subSubDropdownBorder.Background = subSubBannerPal.TabBannerBackgroundBrush;
                        _subSubDropdownBorder.BorderBrush = subSubBannerPal.TabBannerBorderBrush;
                    }
                    else
                    {
                        _subSubDropdownBorder.Background = activePal.ShadedInnerCardBackground;
                        _subSubDropdownBorder.BorderBrush = activePal.AccentForeground;
                    }
                    _subSubDropdownBorder.Visibility = Visibility.Visible;
                }
                else
                {
                    _subSubDropdownBorder.Visibility = Visibility.Collapsed;
                }
            }

            int unifiedCount = _unifiedTopSubTabsPanel.Children.Count;
            bool compactSubRow = unifiedCount >= 5;
            Brush activeSubFlowBrush = showSubSubDropdown
                ? (Brush)activePal.ShadedInnerCardBackground
                : (Brush)activePal.ShadedSurfaceBackground;

            for (int c = 0; c < unifiedCount; c++)
            {
                Button tb = _unifiedTopSubTabsPanel.Children[c] as Button;
                if (tb == null) continue;
                tb.FontSize = compactSubRow ? 11.3 : 11.9;
                tb.Padding = compactSubRow ? new Thickness(8, 4.5, 8, 4.5) : new Thickness(10, 5, 10, 5);
                tb.MinHeight = compactSubRow ? 29 : 31;
                if (Equals(tb.Tag, "active"))
                {
                    tb.Background = activeSubFlowBrush;
                    SurfaceThemePalette.SetTabBottomIndicatorBrush(tb, activeSubFlowBrush);
                    tb.BorderBrush = activePal.AccentForeground;
                }
            }

            if (_cardDeckFrontBorder != null)
            {
                _cardDeckFrontBorder.Background = activePal.ShadedSurfaceBackground;
                _cardDeckFrontBorder.CornerRadius = new CornerRadius(0);
                _cardDeckFrontBorder.BorderThickness = new Thickness(0, 1.4, 0, 0);
                _cardDeckFrontBorder.BorderBrush = activePal.AccentForeground;
            }

            // Apply gentle shaded background tint to top-level single-view Main Pages (Live, LAN, Blocked, Allowlist, Ignored, Logging, Policies, About)
            if (_tabPanels != null &&
                _activeTabIndex >= 0 &&
                _activeTabIndex < _tabPanels.Length &&
                _tabPanels[_activeTabIndex] != null &&
                _activeTabIndex != 5 &&
                _activeTabIndex != 10 &&
                _activeTabIndex != 11 &&
                _activeTabIndex != 12)
            {
                SurfaceThemePalette.ApplyShadedSurfaceToContainer(null, _tabPanels[_activeTabIndex], connectedSurfaceKey);
            }

            if (showSubSubDropdown)
            {
                AlignSubSubDropdownUnderActiveSubTab();
                Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(AlignSubSubDropdownUnderActiveSubTab));
            }
        }

        public void SelectTab(int index)
        {
            UiReentrancyGuard.ScopeToken tabGuard;
            if (!UiReentrancyGuard.TryEnter("ui.main.select_tab", 2, out tabGuard, _baseDir))
            {
                return;
            }
            using (tabGuard)
            {
                SelectTabCore(index);
            }
        }

        private void SelectTabCore(int index)
        {
            int prevTab = _activeTabIndex;
            int routedSubView = -1;
            if (index == 9)
            {
                index = 5;
                routedSubView = 1;
            }
            if (index < 0 || index >= _tabPanels.Length) index = 0;

            bool tierRedirectedToLicense = false;
            int reqTier = PqcLicenseManager.GetRequiredTierForMainTab(index);
            if (_activeLicenseTierLevel > 0 && _activeLicenseTierLevel < reqTier)
            {
                string lockedName = (_baseTabTitles != null && index < _baseTabTitles.Length) ? _baseTabTitles[index] : "Selected";
                string reqName = PqcLicenseManager.GetTierBadgeName(reqTier);
                index = 10;
                routedSubView = -1;
                tierRedirectedToLicense = true;
                if (_settingsWorkspace != null)
                {
                    _settingsWorkspace.SwitchSubPage(5, false);
                }
                SetFooterNotice(lockedName + " requires a WinSecurePC " + reqName + " license — upgrade in Settings → License & Annual Renewal.");
            }

            bool targetPermitted = tierRedirectedToLicense
                ? (IsPermissionAllowedInUi(PermissionCatalog.PageSettingsLicense) || IsMainTabAllowedForCurrentAccount(10))
                : IsMainTabAllowedForCurrentAccount(index);
            if (!targetPermitted)
            {
                if (tierRedirectedToLicense)
                {
                    index = ResolveSafeFallbackMainTab();
                }
                else
                {
                    string lockedName = (_baseTabTitles != null && index < _baseTabTitles.Length) ? _baseTabTitles[index] : "Selected";
                    SetFooterNotice("Access denied: '" + lockedName + "' is restricted for your account role or permissions.");
                    return;
                }
            }
            _activeTabIndex = index;
            if (prevTab != index && _warmachineBottomBanner != null)
            {
                _warmachineBottomBanner.CloseAllPopovers();
            }

            string activePageKey = SurfaceColorCatalog.GetMainTabSurfaceKey(index);
            if (_mainNavBarBorder != null)
            {
                SurfaceThemePalette.ApplyTabBannerStrip(_mainNavBarBorder, "banner.main_tabs");
            }
            if (_topSubNavBannerBorder != null)
            {
                SurfaceThemePalette.ApplyTabBannerStrip(_topSubNavBannerBorder, "banner.sub_tabs");
            }
            if (_cardDeckFrontBorder != null)
            {
                _cardDeckFrontBorder.Background = SurfaceThemePalette.CleanDarkWorkspaceBrush;
                _cardDeckFrontBorder.CornerRadius = new CornerRadius(0);
                _cardDeckFrontBorder.BorderThickness = new Thickness(0, 1.4, 0, 0);
            }
            SyncTrafficAnalysisSubTabStyles();
            if (index == 12 && _threatVaultWorkspace != null)
            {
                _threatVaultWorkspace.SwitchSubPage(_threatVaultWorkspace.ActiveSubPageIndex);
            }
            else if (index == 11 && _llmWorkspace != null)
            {
                _llmWorkspace.SwitchSubPage(_llmWorkspace.ActiveSubPageIndex);
            }
            else if (index == 10 && _settingsWorkspace != null)
            {
                _settingsWorkspace.SwitchSubPage(_settingsWorkspace.ActiveSubPageIndex, !_showcaseServiceMode);
            }
            SyncUnifiedTopSubTabsBar();

            for (int i = 0; i < _tabPanels.Length; i++)
            {
                bool active = i == index;
                _tabPanels[i].Visibility = active ? Visibility.Visible : Visibility.Collapsed;
            }
            ApplyLeftSidebarSectionStyles();

            if (index == 5 && routedSubView >= 0)
            {
                SwitchTrafficAnalysisSubView(routedSubView, false);
            }

            // Highlight matching top-row connection status pill button when its target page is active
            if (_topLivePillBtn != null)
            {
                _topLivePillBtn.BorderBrush = index == 0 ? WidgetTheme.BrushEmerald : WidgetTheme.BrushBorderBright;
                _topLivePillBtn.BorderThickness = index == 0 ? new Thickness(1.6) : new Thickness(1.0);
            }
            if (_topLanPillBtn != null)
            {
                _topLanPillBtn.BorderBrush = index == 7 ? WidgetTheme.BrushSlateGreyBright : WidgetTheme.BrushSlateGreyBorder;
                _topLanPillBtn.BorderThickness = index == 7 ? new Thickness(1.6) : new Thickness(1.0);
            }
            if (_topBlockedPillBtn != null)
            {
                _topBlockedPillBtn.BorderBrush = index == 1 ? WidgetTheme.BrushCrimsonBright : WidgetTheme.BrushCrimson;
                _topBlockedPillBtn.BorderThickness = index == 1 ? new Thickness(1.6) : new Thickness(1.0);
            }
            if (_topLoggedPillBtn != null)
            {
                _topLoggedPillBtn.BorderBrush = index == 2 ? WidgetTheme.BrushAmberBright : WidgetTheme.BrushAmber;
                _topLoggedPillBtn.BorderThickness = index == 2 ? new Thickness(1.6) : new Thickness(1.0);
            }
            SyncTopDataPillHighlight();
            if (_headerBorder != null && Math.Abs(UserDisplaySettings.Current.TopBannerBrightnessPct - 100.0) >= 0.5)
            {
                WidgetTheme.ApplyZoneBrushes(_headerBorder, BrightnessZone.TopBanner);
            }

            ApplyGridsFromSnapshot(true);
            if (index == 14 && _adminMainWorkspace != null && !_adminMainWorkspace.IsRefreshingOverview && !_showcaseServiceMode)
            {
                _adminMainWorkspace.RequestRefreshOverview(null);
            }
            if (index == 2 && !_loggingShowcaseLocked)
            {
                ExecuteLogScan();
            }
            else if (index == 5)
            {
                RefreshForensicTargetCombo();
                if (_trafficSubViewIndex == 1 && !_accessShowcaseLocked && _accessWorkspace != null)
                {
                    _accessWorkspace.RequestQueryNow(false);
                }
                else if (_trafficSubViewIndex == 2 && !_forensicTransferShowcaseLocked && _forensicTransferPanel != null)
                {
                    _forensicTransferPanel.ExecuteQueryNow();
                }
                else if (_trafficSubViewIndex == 3 && !_forensicHeatmapsShowcaseLocked && _forensicHeatmapsWorkspace != null)
                {
                    _forensicHeatmapsWorkspace.ExecuteQueryNow();
                }
            }
            else if (index == 10 && !_settingsShowcaseLocked && !_showcaseServiceMode)
            {
                string selStream = _settingsWorkspace != null ? _settingsWorkspace.SelectedStreamFile : "winsecurepc-app.log";
                RequestLoadSoftwareLogStream(selStream);
                RequestRefreshLlmOverview(null);
                RequestRefreshCommsAndAlertsStatus();
                RequestRefreshThreatVaultOverview();
            }
            else if (index == 11 && !_showcaseServiceMode)
            {
                RequestRefreshLlmOverview(null);
            }
            else if (index == 12 && !_showcaseServiceMode)
            {
                RequestRefreshThreatVaultOverview();
            }
            else if (index == 13 && _executiveDashboardWorkspace != null)
            {
                _executiveDashboardWorkspace.ApplyTelemetryData(_lastSnapshot, null, null, null);
                if (!_showcaseServiceMode && !_executiveDashboardShowcaseLocked)
                {
                    _executiveDashboardWorkspace.RequestTimeframeRefreshNow();
                }
            }

            Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(delegate
            {
                DataGrid activeGrid = GetActiveTabDataGrid();
                if (activeGrid != null)
                {
                    RefreshGridColumnAutoSizes(activeGrid);
                    AutoFitWindowWidthToDisplayedColumns(false);
                }
            }));
        }

        private Rect GetCurrentMonitorWorkArea()
        {
            try
            {
                WindowInteropHelper helper = new WindowInteropHelper(this);
                if (helper.Handle != IntPtr.Zero)
                {
                    Forms.Screen scr = Forms.Screen.FromHandle(helper.Handle);
                    if (scr != null)
                    {
                        PresentationSource src = PresentationSource.FromVisual(this);
                        double scaleX = 1.0, scaleY = 1.0;
                        if (src != null && src.CompositionTarget != null)
                        {
                            scaleX = src.CompositionTarget.TransformToDevice.M11;
                            scaleY = src.CompositionTarget.TransformToDevice.M22;
                        }
                        if (scaleX <= 0) scaleX = 1.0;
                        if (scaleY <= 0) scaleY = 1.0;
                        return new Rect(
                            scr.WorkingArea.Left / scaleX,
                            scr.WorkingArea.Top / scaleY,
                            scr.WorkingArea.Width / scaleX,
                            scr.WorkingArea.Height / scaleY);
                    }
                }
            }
            catch { }
            return SystemParameters.WorkArea;
        }

        private void ApplyWindowChromeForCurrentMode()
        {
            WindowChrome chrome = new WindowChrome
            {
                CaptionHeight = 0,
                CornerRadius = _isBannerMode ? new CornerRadius(8) : new CornerRadius(_isFullScreen ? 0 : (_isCompactAuthWindowMode ? 12 : 10)),
                GlassFrameThickness = new Thickness(0),
                ResizeBorderThickness = (_isBannerMode || _isFullScreen || _isCompactAuthWindowMode) ? new Thickness(0) : new Thickness(6),
                UseAeroCaptionButtons = false
            };
            WindowChrome.SetWindowChrome(this, chrome);
        }

        private void CaptureCurrentExpandedBounds()
        {
            if (_isBannerMode || _isHiddenInTray || _isCompactAuthWindowMode || IsConsoleLockedAtAuthGate) return;
            if (!_isFullScreen && WindowState == WindowState.Normal)
            {
                if (ActualWidth >= 860) _savedExpandedWidth = ActualWidth;
                else if (Width >= 860) _savedExpandedWidth = Width;

                if (ActualHeight >= 520) _savedExpandedHeight = ActualHeight;
                else if (Height >= 520) _savedExpandedHeight = Height;

                if (!double.IsNaN(Left) && !double.IsInfinity(Left) && !double.IsNaN(Top) && !double.IsInfinity(Top))
                {
                    _savedExpandedLeft = Left;
                    _savedExpandedTop = Top;
                    _hasSavedExpandedPosition = true;
                }
            }
        }

        public void LockConsoleSessionOnMinimize()
        {
            if (_showcaseServiceMode || _isFullLicenseLocked) return;

            string tokToLock = _activeAccountSessionToken;
            _activeAccountSessionToken = "";
            _isConsoleLockedByMinimize = true;
            if (_mandatoryAuthOverlay != null)
            {
                _mandatoryAuthOverlay.ResetTransientMfaChallenges();
            }

            ActiveAccountContextDto lockedCtx = null;
            try
            {
                IpcResponse lockResp = SendPriorityBackendCommandOffLock(new IpcRequest
                {
                    Command = "ACCOUNT_LOCK_SESSION",
                    AccountSessionToken = tokToLock,
                    BoolFlag = true
                }, 2500);
                if (lockResp != null && lockResp.ActiveAccountContext != null)
                {
                    lockedCtx = lockResp.ActiveAccountContext;
                }
            }
            catch
            {
            }

            if (lockedCtx == null)
            {
                lockedCtx = _activeAccountContext != null
                    ? new ActiveAccountContextDto
                    {
                        IsAuthenticated = false,
                        RequireExplicitSignIn = true,
                        RequiresInitialSuperAdminSetup = _activeAccountContext.RequiresInitialSuperAdminSetup,
                        InitialSuperAdminUsername = _activeAccountContext.InitialSuperAdminUsername,
                        UserDbSeedFingerprintShort = _activeAccountContext.UserDbSeedFingerprintShort,
                        PasswordDbSeedFingerprintShort = _activeAccountContext.PasswordDbSeedFingerprintShort,
                        SubscriptionId = _activeAccountContext.SubscriptionId,
                        PlanTierLevel = _activeAccountContext.PlanTierLevel,
                        PlanDisplayName = _activeAccountContext.PlanDisplayName
                    }
                    : new ActiveAccountContextDto { IsAuthenticated = false, RequireExplicitSignIn = true };
            }
            ApplyActiveAccountContextToUi(lockedCtx, true);
        }

        private List<Window> CollectSecondaryWindowsSnapshot()
        {
            List<Window> list = new List<Window>();
            Application app = Application.Current;
            if (app != null && app.Windows != null)
            {
                for (int i = 0; i < app.Windows.Count; i++)
                {
                    Window w = app.Windows[i];
                    if (w != null && !ReferenceEquals(w, this) && w.Dispatcher == Dispatcher && !list.Contains(w))
                    {
                        list.Add(w);
                    }
                }
            }

            try
            {
                if (OwnedWindows != null)
                {
                    for (int i = 0; i < OwnedWindows.Count; i++)
                    {
                        Window ow = OwnedWindows[i];
                        if (ow != null && !ReferenceEquals(ow, this) && ow.Dispatcher == Dispatcher && !list.Contains(ow))
                        {
                            list.Add(ow);
                        }
                    }
                }
            }
            catch
            {
            }

            try
            {
                foreach (PresentationSource src in PresentationSource.CurrentSources)
                {
                    if (src == null || src.Dispatcher != Dispatcher) continue;
                    Window sw = src.RootVisual as Window;
                    if (sw != null && !ReferenceEquals(sw, this) && !list.Contains(sw))
                    {
                        list.Add(sw);
                    }
                }
            }
            catch
            {
            }

            return list;
        }

        private static bool IsTransientModalSecondaryDialog(Window win)
        {
            return (win is QuickBlockDialog) ||
                   (win is AccountSignInWindow) ||
                   (win is AuthenticatorMfaQrWindow) ||
                   (win is AdminPasswordDialog);
        }

        private static void SetSecondaryWindowParkedState(Window win, bool parked)
        {
            LiveMapPopoutWindow liveMap = win as LiveMapPopoutWindow;
            if (liveMap != null)
            {
                liveMap.SetParkedWhileConsoleLocked(parked);
                return;
            }
            HoneypotSandboxWindow hpWin = win as HoneypotSandboxWindow;
            if (hpWin != null)
            {
                hpWin.SetParkedWhileConsoleLocked(parked);
                return;
            }
            VirusTotalWindow vtWin = win as VirusTotalWindow;
            if (vtWin != null)
            {
                vtWin.SetParkedWhileConsoleLocked(parked);
            }
        }

        public void CloseAllAttachedSecondaryWindows()
        {
            if (_parkedSecondaryWindows.Count > 0)
            {
                ParkedSecondaryWindowState[] parkedCopy = _parkedSecondaryWindows.ToArray();
                _parkedSecondaryWindows.Clear();
                for (int i = 0; i < parkedCopy.Length; i++)
                {
                    ParkedSecondaryWindowState st = parkedCopy[i];
                    if (st == null || st.WindowRef == null) continue;
                    try { st.WindowRef.Owner = null; } catch { }
                    try { st.WindowRef.Close(); } catch { }
                }
            }

            LiveMapPopoutWindow.CloseAllOpenWindows();
            if (_threatVaultWorkspace != null)
            {
                _threatVaultWorkspace.ClosePopoutSandboxIfOpen();
            }

            List<Window> remaining = CollectSecondaryWindowsSnapshot();
            for (int i = 0; i < remaining.Count; i++)
            {
                Window w = remaining[i];
                if (w == null) continue;
                try { w.Owner = null; } catch { }
                try { w.Close(); } catch { }
            }
        }

        public void ParkOpenSecondaryWindowsForMinimizeLock()
        {
            for (int i = _parkedSecondaryWindows.Count - 1; i >= 0; i--)
            {
                ParkedSecondaryWindowState existing = _parkedSecondaryWindows[i];
                if (existing == null || existing.IsClosed || existing.WindowRef == null || !IsWindowHwndAlive(existing.WindowRef))
                {
                    _parkedSecondaryWindows.RemoveAt(i);
                }
            }

            List<Window> secondary = CollectSecondaryWindowsSnapshot();
            List<ParkedSecondaryWindowState> newlyParked = new List<ParkedSecondaryWindowState>();

            for (int i = 0; i < secondary.Count; i++)
            {
                Window win = secondary[i];
                if (win == null || !IsWindowHwndAlive(win)) continue;

                if (IsTransientModalSecondaryDialog(win))
                {
                    try { win.Owner = null; } catch { }
                    try { win.Close(); } catch { }
                    continue;
                }

                bool alreadyParked = false;
                for (int j = 0; j < _parkedSecondaryWindows.Count; j++)
                {
                    if (ReferenceEquals(_parkedSecondaryWindows[j].WindowRef, win))
                    {
                        alreadyParked = true;
                        break;
                    }
                }
                if (alreadyParked || !win.IsVisible)
                {
                    continue;
                }

                double capturedLeft = win.Left;
                double capturedTop = win.Top;
                double capturedWidth = (win.ActualWidth > 10.0) ? win.ActualWidth : win.Width;
                double capturedHeight = (win.ActualHeight > 10.0) ? win.ActualHeight : win.Height;
                if (win.WindowState != WindowState.Normal)
                {
                    Rect rb = win.RestoreBounds;
                    if (!rb.IsEmpty && rb.Width > 10.0 && rb.Height > 10.0)
                    {
                        capturedLeft = rb.Left;
                        capturedTop = rb.Top;
                        capturedWidth = rb.Width;
                        capturedHeight = rb.Height;
                    }
                }

                LiveMapPopoutWindow liveMap = win as LiveMapPopoutWindow;
                ParkedSecondaryWindowState state = new ParkedSecondaryWindowState
                {
                    WindowRef = win,
                    OriginalOwner = win.Owner,
                    Left = capturedLeft,
                    Top = capturedTop,
                    Width = Math.Max(120.0, capturedWidth),
                    Height = Math.Max(80.0, capturedHeight),
                    SavedWindowState = win.WindowState == WindowState.Minimized ? WindowState.Normal : win.WindowState,
                    SavedShowInTaskbar = win.ShowInTaskbar,
                    SavedTopmost = win.Topmost,
                    WasLiveMapFullscreen = liveMap != null && liveMap.IsFullscreen,
                    LiveMapRestoreBounds = liveMap != null ? liveMap.SavedRestoreBoundsForPark : Rect.Empty
                };

                _parkedSecondaryWindows.Add(state);
                newlyParked.Add(state);
                win.Closed += delegate { state.IsClosed = true; };
            }

            // Detach Owner across all newly parked windows first so Win32 owner hiding cannot shift child bounds or auto-reshow them
            for (int i = 0; i < newlyParked.Count; i++)
            {
                try { newlyParked[i].WindowRef.Owner = null; } catch { }
            }

            for (int i = 0; i < newlyParked.Count; i++)
            {
                Window win = newlyParked[i].WindowRef;
                try
                {
                    SetSecondaryWindowParkedState(win, true);
                    win.WindowStartupLocation = WindowStartupLocation.Manual;
                    win.Topmost = false;
                    win.ShowInTaskbar = false;
                    win.Hide();
                }
                catch
                {
                }
            }
        }

        public void RestoreParkedSecondaryWindowsAfterUnlock()
        {
            if (_parkedSecondaryWindows.Count == 0) return;

            ParkedSecondaryWindowState[] toRestore = _parkedSecondaryWindows.ToArray();
            _parkedSecondaryWindows.Clear();

            for (int i = 0; i < toRestore.Length; i++)
            {
                ParkedSecondaryWindowState st = toRestore[i];
                if (st == null || st.IsClosed || st.WindowRef == null || !IsWindowHwndAlive(st.WindowRef))
                {
                    continue;
                }

                Window win = st.WindowRef;
                try
                {
                    win.WindowStartupLocation = WindowStartupLocation.Manual;
                    win.ShowInTaskbar = st.SavedShowInTaskbar;
                    win.Topmost = st.SavedTopmost;

                    LiveMapPopoutWindow liveMap = win as LiveMapPopoutWindow;
                    if (liveMap != null)
                    {
                        liveMap.RestoreExactBoundsAfterUnpark(
                            st.Left,
                            st.Top,
                            st.Width,
                            st.Height,
                            st.WasLiveMapFullscreen,
                            st.LiveMapRestoreBounds);
                        win.Show();
                        liveMap.RestoreExactBoundsAfterUnpark(
                            st.Left,
                            st.Top,
                            st.Width,
                            st.Height,
                            st.WasLiveMapFullscreen,
                            st.LiveMapRestoreBounds);
                    }
                    else
                    {
                        win.WindowState = WindowState.Normal;
                        win.Left = st.Left;
                        win.Top = st.Top;
                        win.Width = st.Width;
                        win.Height = st.Height;
                        win.Show();
                        win.Left = st.Left;
                        win.Top = st.Top;
                        win.Width = st.Width;
                        win.Height = st.Height;
                        if (st.SavedWindowState == WindowState.Maximized)
                        {
                            win.WindowState = WindowState.Maximized;
                        }
                    }

                    win.UpdateLayout();
                    SetSecondaryWindowParkedState(win, false);
                }
                catch
                {
                }
            }

            // Re-attach original Owner relationships once all restored windows are visible
            for (int i = 0; i < toRestore.Length; i++)
            {
                ParkedSecondaryWindowState st = toRestore[i];
                if (st == null || st.IsClosed || st.WindowRef == null || !IsWindowHwndAlive(st.WindowRef) || !st.WindowRef.IsVisible)
                {
                    continue;
                }
                if (st.OriginalOwner != null && IsWindowHwndAlive(st.OriginalOwner) && st.OriginalOwner.IsVisible && !ReferenceEquals(st.OriginalOwner, st.WindowRef))
                {
                    try { st.WindowRef.Owner = st.OriginalOwner; } catch { }
                }
            }
        }

        public void MinimizeToAlwaysOnTopBanner()
        {
            if (_isFullLicenseLocked)
            {
                return;
            }
            CaptureCurrentExpandedBounds();
            ParkOpenSecondaryWindowsForMinimizeLock();
            _isTransitioningToMinimizedBanner = true;
            try
            {
                LockConsoleSessionOnMinimize();
            }
            finally
            {
                _isTransitioningToMinimizedBanner = false;
            }
            _isCompactAuthWindowMode = false;
            if (_isFullScreen)
            {
                _isFullScreen = false;
                UpdateFullScreenButtonGlyph();
            }

            _isHiddenInTray = false;
            _isBannerMode = true;
            _lastBannerTextSig = null;
            bool snapInitialBannerPos = !_hasSavedBannerPosition;
            if (_uiTimer != null)
            {
                _uiTimer.Interval = TimeSpan.FromMilliseconds(750);
            }

            // If traffic just started getting blocked within the last few seconds right before minimizing, begin flashing immediately
            DateTime nowUtc = DateTime.UtcNow;
            if ((nowUtc - _lastOutboundBlockDetectedUtc).TotalSeconds <= 4.0 && _outboundFlashUntilUtc < nowUtc)
            {
                _outboundFlashUntilUtc = nowUtc.AddSeconds(BlockFlashDurationSeconds);
            }
            if ((nowUtc - _lastInboundBlockDetectedUtc).TotalSeconds <= 4.0 && _inboundFlashUntilUtc < nowUtc)
            {
                _inboundFlashUntilUtc = nowUtc.AddSeconds(BlockFlashDurationSeconds);
            }

            _suppressSizeTracking = true;
            try
            {
                if (IsVisible)
                {
                    Hide();
                }
                if (WindowState != WindowState.Normal)
                {
                    WindowState = WindowState.Normal;
                }
                // Minimize button shows movable Always-on-Top banner and MUST NOT show in the taskbar
                ShowInTaskbar = false;
                ApplyWindowChromeForCurrentMode();
                ApplyWindowModeLayout(false, snapInitialBannerPos);
                Show();
                UpdateLayout();
                UpdateBannerAutoSizeAndBounds(snapInitialBannerPos);
                EnsureMessageHwndForTray();
            }
            finally
            {
                _suppressSizeTracking = false;
            }

            // Second post-Show pass after Win32 WindowChrome / DWM non-client metrics settle so right/bottom borders never clip
            Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(delegate
            {
                if (_isBannerMode && !_isHiddenInTray)
                {
                    UpdateLayout();
                    UpdateBannerAutoSizeAndBounds(false);
                }
            }));

            SyncBannerFlashTimerState(true);
        }

        public void ExpandToMainWindow()
        {
            bool wasBannerOrHidden = _isBannerMode || _isHiddenInTray;
            _isBannerMode = false;
            _isHiddenInTray = false;
            _lastTrayShowUtc = DateTime.UtcNow;
            if (_uiTimer != null)
            {
                _uiTimer.Interval = TimeSpan.FromMilliseconds(1500);
            }
            ClearMinimizedBlockFlashAlert();

            _suppressSizeTracking = true;
            try
            {
                if (wasBannerOrHidden && IsVisible)
                {
                    Hide();
                }
                Topmost = false;
                ShowInTaskbar = true;
                SyncMandatoryAuthGateVisibility();
                ApplyWindowChromeForCurrentMode();
                if (_isCompactAuthWindowMode)
                {
                    if (_bannerRoot != null) _bannerRoot.Visibility = Visibility.Collapsed;
                    if (_expandedRoot != null) _expandedRoot.Visibility = Visibility.Visible;
                    if (_headerBorder != null) _headerBorder.Visibility = Visibility.Collapsed;
                    if (_emergencyLockdownBanner != null) _emergencyLockdownBanner.Visibility = Visibility.Collapsed;
                    if (_expContentHost != null) _expContentHost.Visibility = Visibility.Collapsed;
                    if (_expFooterBorder != null) _expFooterBorder.Visibility = Visibility.Collapsed;
                    if (_outerBorder != null)
                    {
                        _outerBorder.CornerRadius = new CornerRadius(12);
                        _outerBorder.BorderThickness = new Thickness(1.0);
                        _outerBorder.BorderBrush = new SolidColorBrush(Color.FromArgb(115, 34, 211, 238));
                        _outerBorder.Background = new SolidColorBrush(Color.FromRgb(4, 8, 16));
                    }
                    ResizeMode = ResizeMode.NoResize;
                    UpdateCompactAuthWindowAutoSizeAndBounds(true);
                }
                else
                {
                    ApplyWindowModeLayout(!_hasSavedExpandedPosition, false);
                }
                Show();
                if (WindowState == WindowState.Minimized)
                {
                    WindowState = WindowState.Normal;
                }
                EnsureMessageHwndForTray();
            }
            finally
            {
                _suppressSizeTracking = false;
            }

            if (_isCompactAuthWindowMode)
            {
                UpdateLayout();
                UpdateCompactAuthWindowAutoSizeAndBounds(true);
            }
            else
            {
                if (!_initialAutoWidthApplied && !_isFullScreen)
                {
                    _initialAutoWidthApplied = true;
                    AutoFitWindowWidthToDisplayedColumns(true);
                }
                else if (!_isFullScreen && !_hasSavedExpandedPosition)
                {
                    AutoFitWindowWidthToDisplayedColumns(false);
                }
                if (!IsConsoleLockedAtAuthGate)
                {
                    RestoreParkedSecondaryWindowsAfterUnlock();
                }
            }
            Activate();
        }

        public void HideToSystemTray()
        {
            CaptureCurrentExpandedBounds();
            CloseAllAttachedSecondaryWindows();
            if (_isFullScreen)
            {
                _isFullScreen = false;
                UpdateFullScreenButtonGlyph();
            }

            _isBannerMode = false;
            _isHiddenInTray = true;
            LockConsoleSessionOnMinimize();
            if (_uiTimer != null)
            {
                _uiTimer.Interval = TimeSpan.FromMilliseconds(1500);
                if (!_showcaseServiceMode && !_uiTimer.IsEnabled)
                {
                    _uiTimer.Start();
                }
            }
            ClearMinimizedBlockFlashAlert();
            EnsureSystemTrayIconAlive();
            UpdateTrayVisual(_steadyTrayShieldState);
            ShowInTaskbar = false;
            Hide();
        }

        public void RestoreToTaskbarAndActivate()
        {
            ExpandToMainWindow();
        }

        public void ToggleFullScreenMode()
        {
            _suppressSizeTracking = true;
            try
            {
                if (_isHiddenInTray || _isBannerMode)
                {
                    ExpandToMainWindow();
                }
                Topmost = false;

                Rect work = GetCurrentMonitorWorkArea();
                if (!_isFullScreen)
                {
                    _restoreNormalBounds = new Rect(Left, Top, Width, Height);
                    _savedExpandedWidth = Width >= 860 ? Width : _savedExpandedWidth;
                    _savedExpandedHeight = Height >= 520 ? Height : _savedExpandedHeight;
                    _savedExpandedLeft = Left;
                    _savedExpandedTop = Top;
                    _hasSavedExpandedPosition = true;

                    _isFullScreen = true;
                    _outerBorder.CornerRadius = new CornerRadius(0);
                    ResizeMode = ResizeMode.NoResize;
                    MaxHeight = double.PositiveInfinity;
                    Left = work.Left;
                    Top = work.Top;
                    Width = work.Width;
                    Height = work.Height;
                }
                else
                {
                    _isFullScreen = false;
                    _outerBorder.CornerRadius = new CornerRadius(10);
                    ResizeMode = ResizeMode.CanResize;
                    Width = WidgetTheme.ClampSafe(_restoreNormalBounds.Width, 920, work.Width - 12);
                    Height = WidgetTheme.ClampSafe(_restoreNormalBounds.Height, 520, work.Height - 16);
                    Left = WidgetTheme.ClampSafe(_restoreNormalBounds.Left, work.Left + 6, work.Right - Width - 6);
                    Top = WidgetTheme.ClampSafe(_restoreNormalBounds.Top, work.Top + 6, work.Bottom - Height - 6);
                    _savedExpandedWidth = Width;
                    _savedExpandedHeight = Height;
                    _savedExpandedLeft = Left;
                    _savedExpandedTop = Top;
                    _hasSavedExpandedPosition = true;
                }
                ApplyWindowChromeForCurrentMode();
            }
            finally
            {
                _suppressSizeTracking = false;
            }
            UpdateFullScreenButtonGlyph();
            RedrawAllSparklines();
            if (_headerBorder != null && Math.Abs(UserDisplaySettings.Current.TopBannerBrightnessPct - 100.0) >= 0.5)
            {
                WidgetTheme.ApplyZoneBrushes(_headerBorder, BrightnessZone.TopBanner);
            }
            if (_bannerRoot != null && Math.Abs(UserDisplaySettings.Current.MinimizedBannerBrightnessPct - 100.0) >= 0.5)
            {
                WidgetTheme.ApplyZoneBrushes(_bannerRoot, BrightnessZone.MinimizedBanner);
            }
        }

        private void UpdateFullScreenButtonGlyph()
        {
            if (_expFullScreenBtn == null) return;
            RebuildSelectorLabel(_expFullScreenBtn, _isFullScreen ? "❐" : "□");
            _expFullScreenBtn.ToolTip = _isFullScreen ? "Restore Window Size" : "Full Screen";
        }

        private void UpdateBannerAutoSizeAndBounds(bool snapBottomRight)
        {
            if (!_isBannerMode || _outerBorder == null || _bannerRoot == null) return;
            Rect work = GetCurrentMonitorWorkArea();

            _bannerRoot.InvalidateMeasure();
            _outerBorder.InvalidateMeasure();
            _bannerRoot.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
            Size contentDesired = _bannerRoot.DesiredSize;
            Thickness bt = _outerBorder.BorderThickness;
            Thickness bp = _outerBorder.Padding;
            double rawNeededW = contentDesired.Width + bt.Left + bt.Right + bp.Left + bp.Right;
            double rawNeededH = contentDesired.Height + bt.Top + bt.Bottom + bp.Top + bp.Bottom;

            if (rawNeededW < 180.0 || rawNeededH < 30.0)
            {
                _outerBorder.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                rawNeededW = Math.Max(rawNeededW, _outerBorder.DesiredSize.Width);
                rawNeededH = Math.Max(rawNeededH, _outerBorder.DesiredSize.Height);
            }

            // Account for any Win32 / DWM non-client window frame delta if present while visible
            double frameDeltaW = 0.0;
            double frameDeltaH = 0.0;
            if (IsVisible && _outerBorder.ActualWidth > 20.0 && Width > _outerBorder.ActualWidth + 0.5)
            {
                double dw = Width - _outerBorder.ActualWidth;
                if (dw > 0.0 && dw <= 24.0) frameDeltaW = dw;
            }
            if (IsVisible && _outerBorder.ActualHeight > 16.0 && Height > _outerBorder.ActualHeight + 0.5)
            {
                double dh = Height - _outerBorder.ActualHeight;
                if (dh > 0.0 && dh <= 24.0) frameDeltaH = dh;
            }

            double bannerW = Math.Ceiling(WidgetTheme.ClampSafe(Math.Max(220.0, rawNeededW + frameDeltaW + 6.0), 220.0, Math.Max(220.0, work.Width - 20.0)));
            double bannerH = Math.Ceiling(WidgetTheme.ClampSafe(Math.Max(38.0, rawNeededH + frameDeltaH + 4.0), 38.0, 68.0));

            _suppressSizeTracking = true;
            try
            {
                MinWidth = 0;
                MinHeight = 0;
                MaxWidth = double.PositiveInfinity;
                MaxHeight = double.PositiveInfinity;

                Width = bannerW;
                Height = bannerH;
                MinWidth = bannerW;
                MinHeight = bannerH;

                if (snapBottomRight || !_hasSavedBannerPosition)
                {
                    Left = WidgetTheme.ClampSafe(work.Right - bannerW - 16.0, work.Left + 8.0, work.Right - bannerW - 8.0);
                    Top = WidgetTheme.ClampSafe(work.Bottom - bannerH - 16.0, work.Top + 8.0, work.Bottom - bannerH - 8.0);
                    _savedBannerLeft = Left;
                    _savedBannerTop = Top;
                    _hasSavedBannerPosition = true;
                }
                else
                {
                    Left = WidgetTheme.ClampSafe(_savedBannerLeft, work.Left + 8.0, work.Right - bannerW - 8.0);
                    Top = WidgetTheme.ClampSafe(_savedBannerTop, work.Top + 8.0, work.Bottom - bannerH - 8.0);
                }
            }
            finally
            {
                _suppressSizeTracking = false;
            }
        }

        private void ApplyWindowModeLayout(bool initialPlacement, bool snapBannerBottomRight)
        {
            Rect work = GetCurrentMonitorWorkArea();
            _suppressSizeTracking = true;
            try
            {
                // Movable banner stays Always-on-Top; Main dashboard window is NEVER Topmost
                Topmost = _isBannerMode;

                if (_isBannerMode)
                {
                    _outerBorder.CornerRadius = new CornerRadius(8);
                    _outerBorder.BorderThickness = new Thickness(2.0);
                    ResizeMode = ResizeMode.NoResize;
                    _expandedRoot.Visibility = Visibility.Collapsed;
                    _bannerRoot.Visibility = Visibility.Visible;
                    UpdateBannerAutoSizeAndBounds(snapBannerBottomRight);
                }
                else
                {
                    double restoreW = _savedExpandedWidth;
                    double restoreH = _savedExpandedHeight;
                    _outerBorder.CornerRadius = new CornerRadius(10);
                    _outerBorder.BorderThickness = new Thickness(2.2);
                    ResizeMode = ResizeMode.CanResize;
                    _bannerRoot.Visibility = Visibility.Collapsed;
                    _expandedRoot.Visibility = Visibility.Visible;
                    MaxWidth = double.PositiveInfinity;
                    MaxHeight = double.PositiveInfinity;
                    double targetMinW = Math.Min(860, work.Width - 16);
                    double targetMinH = Math.Min(520, work.Height - 24);
                    MinWidth = 0;
                    MinHeight = 0;
                    Width = WidgetTheme.ClampSafe(restoreW, targetMinW, work.Width - 12);
                    Height = WidgetTheme.ClampSafe(restoreH, targetMinH, work.Height - 20);
                    MinWidth = targetMinW;
                    MinHeight = targetMinH;
                    _savedExpandedWidth = Width;
                    _savedExpandedHeight = Height;

                    if (initialPlacement || !_hasSavedExpandedPosition)
                    {
                        Left = WidgetTheme.ClampSafe(work.Left + ((work.Width - Width) / 2.0), work.Left + 6, work.Right - Width - 6);
                        Top = WidgetTheme.ClampSafe(work.Top + ((work.Height - Height) / 2.0), work.Top + 6, work.Bottom - Height - 6);
                        _savedExpandedLeft = Left;
                        _savedExpandedTop = Top;
                        _hasSavedExpandedPosition = true;
                    }
                    else
                    {
                        Left = WidgetTheme.ClampSafe(_savedExpandedLeft, work.Left + 6, work.Right - Width - 6);
                        Top = WidgetTheme.ClampSafe(_savedExpandedTop, work.Top + 6, work.Bottom - Height - 6);
                    }
                }
            }
            finally
            {
                _suppressSizeTracking = false;
            }
            SyncAiAvatarDockVisibility();
            RedrawAllSparklines();
            if (_headerBorder != null && Math.Abs(UserDisplaySettings.Current.TopBannerBrightnessPct - 100.0) >= 0.5)
            {
                WidgetTheme.ApplyZoneBrushes(_headerBorder, BrightnessZone.TopBanner);
            }
            if (_bannerRoot != null && Math.Abs(UserDisplaySettings.Current.MinimizedBannerBrightnessPct - 100.0) >= 0.5)
            {
                WidgetTheme.ApplyZoneBrushes(_bannerRoot, BrightnessZone.MinimizedBanner);
            }
        }

        public void EnsureMessageHwndForTray()
        {
            try
            {
                if (_wmTaskbarCreated == 0)
                {
                    _wmTaskbarCreated = RegisterWindowMessage("TaskbarCreated");
                }
                WindowInteropHelper helper = new WindowInteropHelper(this);
                IntPtr hwnd = helper.EnsureHandle();
                if (hwnd != IntPtr.Zero && (!_trayHookRegistered || _hookedHwnd != hwnd))
                {
                    HwndSource src = HwndSource.FromHwnd(hwnd);
                    if (src != null)
                    {
                        src.AddHook(WndProcTrayHook);
                        _trayHookRegistered = true;
                        _hookedHwnd = hwnd;
                    }
                }
            }
            catch { }
        }

        private IntPtr WndProcTrayHook(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
        {
            if (_wmTaskbarCreated != 0 && (uint)msg == _wmTaskbarCreated)
            {
                ReassertSystemTrayIcon();
            }
            return IntPtr.Zero;
        }

        public void EnsureSystemTrayIconAlive()
        {
            if (_forceExit || _suppressOsTrayIcons) return;
            try
            {
                EnsureMessageHwndForTray();
                if (_trayIcon == null)
                {
                    InitSystemTray();
                }
                else if (!_trayIcon.Visible)
                {
                    _trayIcon.Visible = true;
                }
            }
            catch { }
        }

        private void ReassertSystemTrayIcon()
        {
            if (_trayIcon == null || _forceExit || _suppressOsTrayIcons) return;
            try
            {
                _trayIcon.Visible = false;
                _trayIcon.Visible = true;
            }
            catch { }
        }

        private void InitSystemTray()
        {
            if (_suppressOsTrayIcons) return;

            _trayContextMenu = new Forms.ContextMenuStrip();
            _trayStatusMenuItem = new Forms.ToolStripMenuItem("WinSecurePC Service: Checking...")
            {
                Enabled = false
            };
            _trayContextMenu.Items.Add(_trayStatusMenuItem);
            _trayContextMenu.Items.Add("-");
            _trayContextMenu.Items.Add("Open WinSecurePC", null, delegate { Dispatcher.BeginInvoke(new Action(delegate { ExpandToMainWindow(); })); });
            _trayForensicsNetworkItem = _trayContextMenu.Items.Add("Open Forensics (Network Traffic Analysis)", null, delegate
            {
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    ExpandToMainWindow();
                    if (IsConsoleLockedAtAuthGate) return;
                    if (!IsLicenseTierAllowedInUi(2) || !IsPermissionAllowedInUi(PermissionCatalog.PageForensicsNetwork)) return;
                    SelectTab(5);
                    SwitchTrafficAnalysisSubView(0, false);
                }));
            });
            _trayForensicsLocalItem = _trayContextMenu.Items.Add("Open Forensics (Local System Analysis)", null, delegate
            {
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    ExpandToMainWindow();
                    if (IsConsoleLockedAtAuthGate) return;
                    if (!IsLicenseTierAllowedInUi(2) || !IsPermissionAllowedInUi(PermissionCatalog.PageForensicsLocal)) return;
                    SelectTab(9);
                }));
            });
            bool proTrayAllowed = IsLicenseTierAllowedInUi(2);
            _trayForensicsNetworkItem.Visible = proTrayAllowed;
            _trayForensicsLocalItem.Visible = proTrayAllowed;
            _trayContextMenu.Items.Add("Open Logging", null, delegate
            {
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    ExpandToMainWindow();
                    if (IsConsoleLockedAtAuthGate) return;
                    SelectTab(2);
                }));
            });
            _trayContextMenu.Items.Add("Open Settings & Log Policy", null, delegate
            {
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    ExpandToMainWindow();
                    if (IsConsoleLockedAtAuthGate) return;
                    SelectTab(10);
                }));
            });
            _trayContextMenu.Items.Add("-");
            _trayContextMenu.Items.Add("Export CSV Log", null, delegate
            {
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (IsConsoleLockedAtAuthGate) { ExpandToMainWindow(); return; }
                    OnExportCsvClicked(null, null);
                }));
            });
            _trayContextMenu.Items.Add("-");
            _trayContextMenu.Items.Add("Exit Tray Icon (Admin)", null, delegate
            {
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (EnsureAdminAuthorizedInteractive("Close WinSecurePC desktop guard"))
                    {
                        try
                        {
                            System.Diagnostics.Process curProc = System.Diagnostics.Process.GetCurrentProcess();
                            SendPriorityBackendCommandOffLock(new IpcRequest
                            {
                                Command = "SET_TRAY_WATCHDOG_PAUSE",
                                BoolFlag = true,
                                Minutes = curProc.SessionId,
                                Key = curProc.Id.ToString(),
                                AdminTicket = _adminSessionTicket
                            }, 2500);
                        }
                        catch { }
                        _adminSessionTicket = null;
                        _adminTicketExpiresUtc = DateTime.MinValue;
                        ForceShutdownCleanly();
                    }
                }));
            });

            _currentTrayState = ShieldVisualState.Enforcing;
            _trayIcon = new Forms.NotifyIcon
            {
                Icon = TrayShieldIconRenderer.CreateTrayIcon(ShieldVisualState.Enforcing),
                Text = "WinSecurePC — Service Running",
                ContextMenuStrip = _trayContextMenu,
                Visible = true
            };

            _trayIcon.MouseClick += delegate(object sender, Forms.MouseEventArgs e)
            {
                if (e.Button == Forms.MouseButtons.Left)
                {
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (!_isHiddenInTray && !_isBannerMode && IsVisible && WindowState != WindowState.Minimized)
                        {
                            if ((DateTime.UtcNow - _lastTrayShowUtc).TotalMilliseconds > 400)
                            {
                                HideToSystemTray();
                            }
                        }
                        else
                        {
                            ExpandToMainWindow();
                        }
                    }));
                }
            };
            _trayIcon.DoubleClick += delegate
            {
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    ExpandToMainWindow();
                }));
            };

            SourceInitialized += delegate
            {
                EnsureMessageHwndForTray();
            };

            DispatcherTimer trayRetry = new DispatcherTimer(DispatcherPriority.Background, Dispatcher);
            trayRetry.Interval = TimeSpan.FromMilliseconds(2500);
            trayRetry.Tick += delegate
            {
                trayRetry.Stop();
                if (_trayIcon != null && !_forceExit)
                {
                    _trayIcon.Visible = true;
                }
            };
            trayRetry.Start();
        }

        private void UpdateTrayVisual(ShieldVisualState nextState)
        {
            if (!_forceExit && !_suppressOsTrayIcons && _trayIcon != null && !_trayIcon.Visible)
            {
                try { _trayIcon.Visible = true; } catch { }
            }
            if (_currentTrayState != nextState)
            {
                _currentTrayState = nextState;
                try
                {
                    Icon = TrayShieldIconRenderer.CreateWindowTaskbarIconSource(nextState);
                }
                catch { }
                if (_trayIcon != null)
                {
                    System.Drawing.Icon old = _trayIcon.Icon;
                    _trayIcon.Icon = TrayShieldIconRenderer.CreateTrayIcon(nextState);
                    if (old != null)
                    {
                        try { old.Dispose(); } catch { }
                    }
                }
            }
        }

        public void RefreshUiFromBackend()
        {
            if (_uiTimer != null && !_uiTimer.IsEnabled) return;
            if (System.Threading.Interlocked.Exchange(ref _refreshInFlight, 1) == 1) return;

            System.Threading.ThreadPool.QueueUserWorkItem(delegate
            {
                IpcResponse r = null;
                try
                {
                    r = SendBackendCommand(new IpcRequest { Command = "GET_SNAPSHOT" });
                }
                catch
                {
                }
                finally
                {
                    System.Threading.Interlocked.Exchange(ref _refreshInFlight, 0);
                }

                if (r != null && r.Ok && r.Snapshot != null)
                {
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (_forceExit || _showcaseServiceMode || (_uiTimer != null && !_uiTimer.IsEnabled)) return;
                        _lastSnapshot = r.Snapshot;
                        if (r.ActiveAccountContext != null)
                        {
                            ApplyActiveAccountContextToUi(r.ActiveAccountContext);
                        }
                        ApplySnapshotToUi();
                    }));
                }
            });
        }

        public void InjectVerificationSampleSnapshot(TelemetrySnapshot sample)
        {
            if (_uiTimer != null) _uiTimer.Stop();
            _showcaseServiceMode = true;
            _hasBlockCounterBaseline = false;
            _lastOutboundBlockDetectedUtc = DateTime.MinValue;
            _lastInboundBlockDetectedUtc = DateTime.MinValue;
            ClearMinimizedBlockFlashAlert();
            _lastSnapshot = sample;
            ApplySnapshotToUi();
            AutoFitWindowWidthToDisplayedColumns(true);
        }

        public void SimulateLiveSnapshotUpdateForVerification(TelemetrySnapshot updatedSnapshot)
        {
            _lastSnapshot = updatedSnapshot;
            ApplySnapshotToUi();
        }

        private void EnsureLocalRollingUpgradeFallback()
        {
            if (_localForensicFallback != null) return;
            string sharedLogs = System.IO.Path.Combine(_baseDir, "logs");
            string sharedLedger = System.IO.Path.Combine(sharedLogs, "forensic-transfers.jsonl");
            if (File.Exists(sharedLedger))
            {
                _localForensicFallback = new ForensicTransferStore(sharedLogs);
            }
            else
            {
                string userLogs = System.IO.Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "WinSecurePC",
                    "logs");
                _localForensicFallback = new ForensicTransferStore(userLogs);
            }
        }

        private void ApplySnapshotToUi()
        {
            TelemetrySnapshot s = _lastSnapshot;
            if (s == null) return;

            SyncLicenseEntitlementStateFromSnapshot(s.LicenseStatus);
            if (_forensicHeatmapsWorkspace != null)
            {
                _forensicHeatmapsWorkspace.UpdateHostOriginFromSnapshot(s);
            }
            if (_isFullLicenseLocked)
            {
                return;
            }

            if (!_suppressOsTrayIcons && (_usingRemoteService && !string.Equals(s.ServerVersion ?? "", AppConstants.Version, StringComparison.Ordinal) ||
                s.NetworkInterfaces == null || s.NetworkInterfaces.Count == 0))
            {
                try
                {
                    _localNetFallback.SampleNow();
                    LiveNetworkSummary fbNet = _localNetFallback.GetLatestSummary();
                    if (fbNet != null)
                    {
                        if (s.NetworkInterfaces == null || s.NetworkInterfaces.Count == 0)
                        {
                            s.NetworkInterfaces = fbNet.Interfaces != null
                                ? new List<NetworkInterfaceDetailInfo>(fbNet.Interfaces)
                                : new List<NetworkInterfaceDetailInfo>();
                        }
                        if (string.IsNullOrEmpty(s.ActiveInterfaceMac) || s.ActiveInterfaceMac == "—")
                        {
                            s.ActiveInterfaceMac = fbNet.ActiveInterfaceMac;
                        }
                        if (string.IsNullOrEmpty(s.ActiveConnectionType))
                        {
                            s.ActiveConnectionType = fbNet.ActiveConnectionType;
                        }
                        if (s.ActiveInterfaceTotalBytes <= 0 && string.IsNullOrEmpty(s.ActiveInterfaceTotalText))
                        {
                            s.ActiveInterfaceRxBytes = fbNet.ActiveInterfaceRxBytes;
                            s.ActiveInterfaceTxBytes = fbNet.ActiveInterfaceTxBytes;
                            s.ActiveInterfaceTotalBytes = fbNet.ActiveInterfaceTotalBytes;
                            s.ActiveInterfaceTotalText = fbNet.ActiveInterfaceTotalText;
                        }
                    }
                    if (_usingRemoteService && !string.Equals(s.ServerVersion ?? "", AppConstants.Version, StringComparison.Ordinal) && s.ActiveConnections != null)
                    {
                        EnsureLocalRollingUpgradeFallback();
                        _localForensicFallback.UpdateFromLiveConnections(s.ActiveConnections, _localNetFallback, DateTime.UtcNow);
                    }
                }
                catch { }
            }

            if (_localLockdownOverrideActive)
            {
                if (s.EmergencyLockdownActive || (s.Policy != null && s.Policy.EmergencyLockdownActive))
                {
                    _localLockdownOverrideActive = false;
                }
                else
                {
                    s.EmergencyLockdownActive = true;
                    s.EmergencyLockdownSinceUtcIso = _localLockdownOverrideSinceUtcIso;
                }
            }

            SolidColorBrush modeFg;
            SolidColorBrush modeBg;
            ShieldVisualState shieldState;
            string modeLabel = s.EngineMode ?? "TRACKING";

            bool serviceRunning = _usingRemoteService || _showcaseServiceMode;
            bool lockdownActive = s.EmergencyLockdownActive || (s.Policy != null && s.Policy.EmergencyLockdownActive);
            bool isMonitorNow = !lockdownActive && (s.MonitorRemainingSeconds > 0 || modeLabel.StartsWith("MONITOR"));
            bool hasAckWatermarkEarly = !string.IsNullOrEmpty(s.LastAckUtcIso) || (s.Policy != null && !string.IsNullOrEmpty(s.Policy.LastAckUtcIso));
            int visibleBlockedCntEarly = (s.RecentBlockedEvents != null && s.RecentBlockedEvents.Count > 0)
                ? s.RecentBlockedEvents.Count
                : Math.Max(0, s.ConsolidatedBlockedRowCount);
            bool activeOutBlockAlert = _showcaseServiceMode
                ? (s.TotalBlockedOutbound > 0)
                : (hasAckWatermarkEarly ? (s.UnackedBlockedOutbound > 0) : (visibleBlockedCntEarly > 0));

            if (lockdownActive)
            {
                modeFg = WidgetTheme.BrushCrimsonBright;
                modeBg = WidgetTheme.BrushCrimsonDim;
                shieldState = ShieldVisualState.BlockedOutboundAlert;
                modeLabel = "■ LOCKDOWN";
            }
            else if (isMonitorNow)
            {
                modeFg = WidgetTheme.BrushAmber;
                modeBg = WidgetTheme.BrushAmberDim;
                shieldState = ShieldVisualState.MonitorOrAlert;
                modeLabel = s.MonitorRemainingSeconds > 0
                    ? string.Format("MONITOR ({0}s)", s.MonitorRemainingSeconds)
                    : "MONITOR-ONLY";
            }
            else if (serviceRunning && s.WfpKernelActive)
            {
                modeFg = WidgetTheme.BrushEmerald;
                modeBg = WidgetTheme.BrushEmeraldDim;
                shieldState = activeOutBlockAlert ? ShieldVisualState.MonitorOrAlert : ShieldVisualState.Enforcing;
                modeLabel = "SERVICE ON";
            }
            else if (s.WfpKernelActive)
            {
                modeFg = WidgetTheme.BrushEmerald;
                modeBg = WidgetTheme.BrushEmeraldDim;
                shieldState = activeOutBlockAlert ? ShieldVisualState.MonitorOrAlert : ShieldVisualState.Enforcing;
            }
            else
            {
                modeFg = WidgetTheme.BrushCyan;
                modeBg = WidgetTheme.BrushCyanDim;
                shieldState = ShieldVisualState.TrackingStandalone;
            }

            string taskbarTitle = serviceRunning
                ? "WinSecurePC — Service Running (Enforcing)"
                : (s.WfpKernelActive ? "WinSecurePC — Enforcing (Standalone)" : "WinSecurePC — Tracking (Standalone)");
            if (!string.Equals(Title, taskbarTitle, StringComparison.Ordinal))
            {
                Title = taskbarTitle;
            }

            _steadyModeShieldBrush = modeFg;
            _steadyTrayShieldState = shieldState;

            EvaluateBlockedTrafficFlashTriggers(s);
            bool activelyFlashingBannerOrTray = (_isBannerMode || _isHiddenInTray) &&
                (DateTime.UtcNow < _outboundFlashUntilUtc || DateTime.UtcNow < _inboundFlashUntilUtc);
            if (!activelyFlashingBannerOrTray)
            {
                UpdateTrayVisual(shieldState);
                if (_bannerShieldHost != null && !ReferenceEquals(_lastBannerShieldBrush, modeFg))
                {
                    _lastBannerShieldBrush = modeFg;
                    _bannerShieldHost.Content = TrayShieldIconRenderer.CreateVectorShieldGraphic(20, modeFg);
                }
            }
            _expShieldHost.Content = TrayShieldIconRenderer.CreateVectorShieldGraphic(28, modeFg);

            _expModeText.Text = modeLabel;
            _expModeText.Foreground = modeFg;
            _expModeBadge.Background = modeBg;
            _expModeBadge.BorderBrush = modeFg;

            string nicName = !string.IsNullOrEmpty(s.ActiveInterfaceName) ? s.ActiveInterfaceName : "Active NIC";
            string localIp = ResolveLocalInterfaceIp(s);
            string nicMacHdr = (!string.IsNullOrEmpty(s.ActiveInterfaceMac) && s.ActiveInterfaceMac != "—")
                ? s.ActiveInterfaceMac
                : "";
            if (string.IsNullOrEmpty(nicMacHdr) && s.NetworkInterfaces != null && s.NetworkInterfaces.Count > 0)
            {
                nicMacHdr = s.NetworkInterfaces[0].MacAddress ?? "";
            }
            string ipTag = !string.IsNullOrEmpty(localIp) ? (" · " + localIp) : "";
            string macTag = (!string.IsNullOrEmpty(nicMacHdr) && nicMacHdr != "—") ? (" · " + nicMacHdr) : "";
            string linkSpd = !string.IsNullOrEmpty(s.ActiveInterfaceLinkSpeed) && s.ActiveInterfaceLinkSpeed != "—"
                ? (" · " + s.ActiveInterfaceLinkSpeed)
                : "";
            string vpnTag = s.VpnTunnelDetected && !string.Equals(s.VpnAdapterName, nicName, StringComparison.OrdinalIgnoreCase)
                ? (" + VPN:" + s.VpnAdapterName)
                : "";
            int nicCount = (s.NetworkInterfaces != null && s.NetworkInterfaces.Count > 0) ? s.NetworkInterfaces.Count : 1;
            _expNicText.Text = nicName + ipTag + macTag + linkSpd + vpnTag;
            string nicTooltip = string.Format(
                "Active Traffic Interface: {0}{1}\nLocal IP: {2}   |   Hardware MAC: {3}\nAdapter: {4}\nDetected Interfaces with MAC: {5} — Click to open Multi-Interface Dropdown",
                nicName,
                linkSpd,
                string.IsNullOrEmpty(localIp) ? "—" : localIp,
                string.IsNullOrEmpty(nicMacHdr) ? "—" : nicMacHdr,
                string.IsNullOrEmpty(s.ActiveInterfaceDescription) ? nicName : s.ActiveInterfaceDescription,
                nicCount);
            if (_expNicBtn != null) _expNicBtn.ToolTip = nicTooltip;
            _expNicPill.ToolTip = nicTooltip;
            if (_nicDropdownBackdrop != null && _nicDropdownBackdrop.Visibility == Visibility.Visible)
            {
                RebuildHeaderInterfacesDropdownRows(s);
            }

            UpdateTopHeaderPublicWanPill(s, localIp);

            string rxTxt = !string.IsNullOrEmpty(s.DataRateRxText) ? s.DataRateRxText : "↓ 0 B/s";
            string txTxt = !string.IsNullOrEmpty(s.DataRateTxText) ? s.DataRateTxText : "↑ 0 B/s";
            _expRxSpeedText.Text = rxTxt;
            _expTxSpeedText.Text = txTxt;
            _expSpeedPill.ToolTip = string.Format("Real-Time Interface Throughput ({0}{1}): {2}  {3}", nicName, ipTag, rxTxt, txTxt);

            if (_expTotalDataValText != null)
            {
                _expTotalDataValText.Text = !string.IsNullOrEmpty(s.ActiveInterfaceTotalText) ? s.ActiveInterfaceTotalText : "0 B";
            }
            if (_expTotalDataBtn != null)
            {
                string connKind = !string.IsNullOrEmpty(s.ActiveConnectionType) ? s.ActiveConnectionType : nicName;
                string nicMac = !string.IsNullOrEmpty(s.ActiveInterfaceMac) ? s.ActiveInterfaceMac : "—";
                string suffixHint = IsLicenseTierAllowedInUi(2)
                    ? "\nClick to open Forensic Connection Speed & Data Transfer History in Traffic Analysis"
                    : "";
                _expTotalDataBtn.ToolTip = string.Format(
                    "Total Data Transferred ({0} · {1} · MAC {2}): {3}\nDownloaded: {4}   ·   Uploaded: {5}{6}",
                    connKind,
                    string.IsNullOrEmpty(localIp) ? nicName : localIp,
                    nicMac,
                    !string.IsNullOrEmpty(s.ActiveInterfaceTotalText) ? s.ActiveInterfaceTotalText : "0 B",
                    ForensicTransferStore.FormatByteSize(s.ActiveInterfaceRxBytes),
                    ForensicTransferStore.FormatByteSize(s.ActiveInterfaceTxBytes),
                    suffixHint);
            }

            SyncEmergencyLockdownVisualState(s);
            SyncLlmDashboardVisibilityAndControls(s.LlmStatus);

            string activeProf = !string.IsNullOrEmpty(s.ActiveFirewallProfile) ? s.ActiveFirewallProfile : "Public";
            bool profFwOn = s.ActiveProfileFirewallOn;
            if (lockdownActive)
            {
                _expProfileText.Text = string.Format("{0} · LOCKED", activeProf);
                _expProfileText.Foreground = WidgetTheme.BrushCrimsonBright;
                _expProfileBadge.BorderBrush = WidgetTheme.BrushCrimsonBright;
            }
            else if (isMonitorNow)
            {
                _expProfileText.Text = s.MonitorRemainingSeconds > 0
                    ? string.Format("{0} · MONITOR ({1}s)", activeProf, s.MonitorRemainingSeconds)
                    : string.Format("{0} · MONITOR", activeProf);
                _expProfileText.Foreground = WidgetTheme.BrushAmberBright;
                _expProfileBadge.BorderBrush = WidgetTheme.BrushAmber;
            }
            else
            {
                _expProfileText.Text = string.Format("{0} · {1}", activeProf, profFwOn ? "ON" : "OFF");
                _expProfileText.Foreground = profFwOn ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCrimson;
                _expProfileBadge.BorderBrush = profFwOn ? WidgetTheme.BrushBorder : WidgetTheme.BrushCrimson;
            }
            _expProfileBadge.ToolTip = string.Format("Windows Firewall & WFP Mode: {0} ({1})", _expProfileText.Text, modeLabel);

            int lanCnt = (s.ActiveLanPeers != null && s.ActiveLanPeers.Count > 0)
                ? s.ActiveLanPeers.Count
                : Math.Max(0, s.ActiveLanPeerCount);
            long totalBlockedAll = Math.Max(0L, s.TotalBlockedOutbound) + Math.Max(0L, s.TotalBlockedInbound);
            bool hasAckWatermark = !string.IsNullOrEmpty(s.LastAckUtcIso) || (s.Policy != null && !string.IsNullOrEmpty(s.Policy.LastAckUtcIso));
            long unackedTotal = Math.Max(0, s.UnackedBlockedOutbound) + Math.Max(0, s.UnackedBlockedInbound);
            int visibleConsolidatedBlocked = (s.RecentBlockedEvents != null && s.RecentBlockedEvents.Count > 0)
                ? s.RecentBlockedEvents.Count
                : Math.Max(0, s.ConsolidatedBlockedRowCount);
            int ackedHistoryCount = 0;
            if (s.RecentBlockedEvents != null)
            {
                for (int bi = 0; bi < s.RecentBlockedEvents.Count; bi++)
                {
                    if (s.RecentBlockedEvents[bi] != null && s.RecentBlockedEvents[bi].IsAcked)
                        ackedHistoryCount++;
                }
            }
            long pillBlockedDisplayCount = (_showcaseServiceMode && !hasAckWatermark)
                ? totalBlockedAll
                : (hasAckWatermark ? unackedTotal : (long)visibleConsolidatedBlocked);
            long totalFlaggedNonFvey = Math.Max(0L, s.TotalFlaggedNonFvey);
            long totalLoggedFlows = Math.Max(0L, s.TotalTrackedSession);

            string profUpper = activeProf.ToUpperInvariant();
            string fwBannerText = lockdownActive
                ? "■ LOCKDOWN"
                : (profFwOn ? profUpper : (profUpper + " OFF"));
            string activeBannerText = s.ActiveAllowedConnections.ToString("N0");
            string lanBannerText = lanCnt.ToString("N0");
            string blockedBannerText = pillBlockedDisplayCount.ToString("N0");
            string loggedBannerText = totalFlaggedNonFvey.ToString("N0");

            _bannerFwVal.Text = fwBannerText;
            _bannerFwVal.Foreground = lockdownActive
                ? WidgetTheme.BrushCrimsonBright
                : (profFwOn ? WidgetTheme.BrushTextSecondary : WidgetTheme.BrushCrimsonBright);
            _bannerActiveVal.Text = activeBannerText;
            if (_bannerLivePill != null)
            {
                _bannerLivePill.ToolTip = string.Format("Live Connections: {0} (click to open)", activeBannerText);
            }
            if (_bannerLanVal != null) _bannerLanVal.Text = lanBannerText;
            if (_bannerLanPill != null)
            {
                _bannerLanPill.ToolTip = string.Format("Local Network (LAN): {0} (click to open)", lanBannerText);
            }
            _bannerOutBlockVal.Text = blockedBannerText;
            if (_bannerOutBlockPill != null)
            {
                _bannerOutBlockPill.ToolTip = string.Format("Blocked Traffic: {0} (Outbound: {1:N0} · Inbound: {2:N0} — click to open)",
                    blockedBannerText, s.TotalBlockedOutbound, s.TotalBlockedInbound);
            }
            if (_bannerLoggedVal != null) _bannerLoggedVal.Text = loggedBannerText;
            if (_bannerLoggedPill != null)
            {
                _bannerLoggedPill.ToolTip = string.Format("Medium-Threat Non-FVEY Logged Flows: {0} (click to open)", loggedBannerText);
            }

            string nextBannerSig = string.Concat(fwBannerText, "|", activeBannerText, "|", lanBannerText, "|", blockedBannerText, "|", loggedBannerText);
            if (!string.Equals(_lastBannerTextSig, nextBannerSig, StringComparison.Ordinal))
            {
                _lastBannerTextSig = nextBannerSig;
                if (_isBannerMode)
                {
                    UpdateBannerAutoSizeAndBounds(false);
                }
            }
            SyncBannerFlashTimerState(false);

            // Keep System Tray tooltip (<= 63-char Win32 NOTIFYICONDATA limit) and Tray context-menu header live even when console is minimized & locked!
            string trayPostureShort = lockdownActive ? "LOCK" : (isMonitorNow ? "MON" : (s.WfpKernelActive ? "ON" : "TRK"));
            string nextTrayTip = string.Format(
                "WinSecurePC {0} | L:{1} LAN:{2} Blk:{3} Log:{4}",
                trayPostureShort,
                s.ActiveAllowedConnections,
                lanCnt,
                pillBlockedDisplayCount,
                totalFlaggedNonFvey);
            if (nextTrayTip.Length > 63) nextTrayTip = nextTrayTip.Substring(0, 63);
            _lastTrayTooltipSummary = nextTrayTip;
            if (_trayIcon != null && !string.Equals(_trayIcon.Text, nextTrayTip, StringComparison.Ordinal))
            {
                try { _trayIcon.Text = nextTrayTip; } catch { }
            }

            string trayPostureFull = lockdownActive
                ? "LOCKDOWN"
                : (isMonitorNow ? "Monitor-Only" : (serviceRunning ? "Service Enforcing" : "Standalone"));
            string nextTrayMenuSummary = string.Format(
                "WinSecurePC ({0}) — Live: {1} · LAN: {2} · Blocked: {3} · Logged: {4}",
                trayPostureFull,
                activeBannerText,
                lanBannerText,
                blockedBannerText,
                loggedBannerText);
            _lastTrayMenuStatusSummary = nextTrayMenuSummary;
            if (_trayStatusMenuItem != null && !string.Equals(_trayStatusMenuItem.Text, nextTrayMenuSummary, StringComparison.Ordinal))
            {
                _trayStatusMenuItem.Text = nextTrayMenuSummary;
            }

            // Top-row clickable connection status pill buttons
            if (_topLivePillCount != null)
            {
                _topLivePillCount.Text = s.ActiveAllowedConnections.ToString("N0");
            }
            if (_topLivePillBtn != null)
            {
                _topLivePillBtn.ToolTip = string.Format("Active Live Connections: {0:N0} ({1:N0} total logged)\nClick to open Live Connections",
                    s.ActiveAllowedConnections, totalLoggedFlows);
            }
            if (_topLanPillCount != null)
            {
                _topLanPillCount.Text = lanCnt.ToString("N0");
            }
            if (_topLanPillBtn != null)
            {
                _topLanPillBtn.ToolTip = string.Format("Local Network (LAN) & Virtual Switch Peers: {0:N0}\nClick to open Local Network", lanCnt);
            }
            if (_topBlockedPillCount != null)
            {
                _topBlockedPillCount.Text = pillBlockedDisplayCount.ToString("N0");
            }
            if (_topBlockedPillBtn != null)
            {
                _topBlockedPillBtn.ToolTip = string.Format(
                    "Blocked Traffic: {0:N0} unread/active ({1:N0} consolidated domain/IP row(s) · {2:N0} ack'd · {3:N0} ignored · Total hits Out: {4:N0} / In: {5:N0})\nClick to open Blocked page",
                    pillBlockedDisplayCount,
                    visibleConsolidatedBlocked,
                    ackedHistoryCount,
                    s.IgnoredBlockedEventsCount,
                    s.TotalBlockedOutbound,
                    s.TotalBlockedInbound);
            }
            if (_topLoggedPillCount != null)
            {
                _topLoggedPillCount.Text = totalFlaggedNonFvey.ToString("N0");
            }
            if (_topLoggedPillBtn != null)
            {
                _topLoggedPillBtn.ToolTip = string.Format(
                    "Medium-Threat Non-FVEY Logged Flows: {0:N0} (outside USA, US Territories & FVEY · {1:N0} total background logs)\nClick to inspect Non-FVEY flagged flows",
                    totalFlaggedNonFvey,
                    totalLoggedFlows);
            }

            if (_tabButtons != null && _tabButtons.Length > 8)
            {
                if (!Equals(_tabButtons[7].Content, "Local Network"))
                {
                    _tabButtons[7].Content = "Local Network";
                }
                if (!Equals(_tabButtons[8].Content, "Ignored"))
                {
                    _tabButtons[8].Content = "Ignored";
                }
            }

            if (_hdrAckAlertsBtn != null)
            {
                string ackText = unackedTotal > 0
                    ? ("✓ Ack Alerts (" + unackedTotal + ")")
                    : (_showcaseServiceMode && !hasAckWatermark ? "✓ Ack Alerts" : "✓ All Ack'd");
                if (!string.Equals(_lastHdrAckLabel, ackText, StringComparison.Ordinal) && !_hdrAckAlertsBtn.IsPressed)
                {
                    _lastHdrAckLabel = ackText;
                    Button ackStyled = unackedTotal > 0
                        ? WidgetTheme.MakeTacticalButton(ackText, WidgetTheme.BrushAmberBright, WidgetTheme.BrushAmberDim, WidgetTheme.BrushAmber, new Thickness(10, 4, 10, 4))
                        : WidgetTheme.MakeTacticalButton(ackText, WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 4, 10, 4));
                    _hdrAckAlertsBtn.Template = ackStyled.Template;
                    _hdrAckAlertsBtn.Foreground = unackedTotal > 0 ? WidgetTheme.BrushAmberBright : WidgetTheme.BrushEmerald;
                }
            }
            if (_ackAlertsBtn != null)
            {
                string footerAckText = unackedTotal > 0
                    ? ("✓ Ack Alerts (" + unackedTotal + ")")
                    : (_showcaseServiceMode && !hasAckWatermark ? "✓ Ack Alerts" : "✓ All Ack'd");
                if (!string.Equals(_lastFooterAckLabel, footerAckText, StringComparison.Ordinal) && !_ackAlertsBtn.IsPressed)
                {
                    _lastFooterAckLabel = footerAckText;
                    Button footerStyled = unackedTotal > 0
                        ? WidgetTheme.MakeTacticalButton(footerAckText, WidgetTheme.BrushAmberBright, WidgetTheme.BrushAmberDim, WidgetTheme.BrushAmber, new Thickness(10, 4, 10, 4))
                        : WidgetTheme.MakeTacticalButton(footerAckText, WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 4, 10, 4));
                    _ackAlertsBtn.Template = footerStyled.Template;
                    _ackAlertsBtn.Foreground = unackedTotal > 0 ? WidgetTheme.BrushAmberBright : WidgetTheme.BrushEmerald;
                }
            }
            if (_chkShowAckedHistory != null)
            {
                string histLabel = ackedHistoryCount > 0 ? ("Show Ack'd History (" + ackedHistoryCount + ")") : "Show Ack'd History";
                if (!string.Equals(Convert.ToString(_chkShowAckedHistory.Content), histLabel, StringComparison.Ordinal))
                {
                    _chkShowAckedHistory.Content = histLabel;
                }
            }

            if (s.Policy != null)
            {
                _suppressCheckEvents = true;
                _chkChina.IsChecked = s.Policy.BlockChina;
                _chkRussia.IsChecked = s.Policy.BlockRussia;
                _chkIran.IsChecked = s.Policy.BlockIran;
                _chkMiddleEast.IsChecked = s.Policy.BlockMiddleEast;
                _chkApac.IsChecked = s.Policy.BlockAsiaPacific;
                _chkDomains.IsChecked = s.Policy.BlockDisallowedDomains;
                if (_chkAdDomains != null) _chkAdDomains.IsChecked = s.Policy.BlockAdDomains;
                _suppressCheckEvents = false;

                RebuildCustomRegionCheckboxes(s.Policy.CustomRegions);
            }

            int allowRuleCount = (s.Policy != null && s.Policy.Allowlist != null) ? s.Policy.Allowlist.Count : 0;
            int blockRuleCount = (s.Policy != null && s.Policy.Blocklist != null) ? s.Policy.Blocklist.Count : 0;
            _sysDiagSummary.Text = string.Format(
                CultureInfo.InvariantCulture,
                "ALLOWLIST & CUSTOM RULES   ·   {0} Allow   ·   {1} Block",
                allowRuleCount,
                blockRuleCount);

            _footerLeftText.Text = serviceRunning
                ? ("Service Running (Auto-Start) · " + s.WfpStatusDetail)
                : s.WfpStatusDetail;
            string pqcBadge = (s.PqcStatus != null && s.PqcStatus.Cnsa20Compliant)
                ? "CNSA 2.0 Dual-PQC"
                : "DPAPI+SHA512 Vault";
            _footerRightText.Text = string.Format("{0} · GeoIP {1} ({2} CC) · FVEY Tracked", pqcBadge, s.GeoIpBuiltUtc, s.GeoIpCountriesCount);

            ApplyAboutTelemetryFromSnapshot(s);
            ApplyGridsFromSnapshot();
            RefreshForensicTargetCombo();
            if (_activeTabIndex == 13 && _executiveDashboardWorkspace != null)
            {
                _executiveDashboardWorkspace.ApplyTelemetryData(s, null, null, null);
                if (!_executiveDashboardShowcaseLocked && !_showcaseServiceMode && !_isBannerMode && !_isHiddenInTray)
                {
                    if ((DateTime.UtcNow - _lastExecutiveDashboardAutoSyncUtc).TotalSeconds >= 12.0)
                    {
                        _executiveDashboardWorkspace.RequestTimeframeRefreshNow();
                    }
                }
            }
            if (_activeTabIndex == 5 && _trafficSubViewIndex == 1 && !_accessShowcaseLocked && !_isBannerMode && !_isHiddenInTray && _accessWorkspace != null)
            {
                if ((DateTime.UtcNow - _lastAccessAutoSyncUtc).TotalSeconds >= 6.0)
                {
                    _accessWorkspace.RequestQueryNow(false);
                }
            }
            RedrawAllSparklines();
            if (_headerBorder != null && Math.Abs(UserDisplaySettings.Current.TopBannerBrightnessPct - 100.0) >= 0.5)
            {
                WidgetTheme.ApplyZoneBrushes(_headerBorder, BrightnessZone.TopBanner);
            }
            if (_bannerRoot != null && Math.Abs(UserDisplaySettings.Current.MinimizedBannerBrightnessPct - 100.0) >= 0.5)
            {
                WidgetTheme.ApplyZoneBrushes(_bannerRoot, BrightnessZone.MinimizedBanner);
            }
        }

        private void TriggerManualPublicIpReverify()
        {
            if (_suppressOsTrayIcons)
            {
                SetFooterNotice("Public WAN IP & GeoIP verified via Supply-Chain Quorum Gate.");
                return;
            }
            if (_lastSnapshot != null && _lastSnapshot.EmergencyLockdownActive)
            {
                SetFooterNotice("STOP TRAFFIC Lockdown is active — external Public IP queries are blocked.");
                return;
            }
            _lastClientPublicIpProbeUtc = DateTime.MinValue;
            SetFooterNotice("Re-verifying Public WAN IP across independent HTTPS providers (AWS, Ipify, Cloudflare) + Offline GeoIP...");
            ScheduleClientPublicIpProbe(ResolveLocalInterfaceIp(_lastSnapshot), _lastSnapshot != null ? _lastSnapshot.Policy : null, true);
        }

        private void UpdateTopHeaderPublicWanPill(TelemetrySnapshot s, string localIp)
        {
            if (_expWanText == null || s == null) return;

            if (s.EmergencyLockdownActive)
            {
                _expWanText.Text = "LOCKED · Traffic Stopped";
                _expWanText.Foreground = WidgetTheme.BrushCrimsonBright;
                if (_expWanBtn != null)
                {
                    _expWanBtn.BorderBrush = WidgetTheme.BrushCrimsonBright;
                    _expWanBtn.ToolTip = "STOP TRAFFIC Emergency Lockdown is active — all external WAN traffic is blocked.";
                }
                return;
            }

            string pubIp = !string.IsNullOrEmpty(s.PublicIp) ? s.PublicIp : "";
            string pubCity = !string.IsNullOrEmpty(s.PublicCity) ? s.PublicCity : "";
            string pubRegion = !string.IsNullOrEmpty(s.PublicRegion) ? s.PublicRegion : "";
            string pubRegionCode = !string.IsNullOrEmpty(s.PublicRegionCode) ? s.PublicRegionCode : "";
            string pubCc = !string.IsNullOrEmpty(s.PublicCountryCode) ? s.PublicCountryCode : "";
            string pubCountry = !string.IsNullOrEmpty(s.PublicCountryName) ? s.PublicCountryName : "";
            string pubOrg = !string.IsNullOrEmpty(s.PublicProviderOrg) ? s.PublicProviderOrg : "";
            string trustBadge = !string.IsNullOrEmpty(s.PublicIpTrustBadge) ? s.PublicIpTrustBadge : "";
            string trustDetail = !string.IsNullOrEmpty(s.PublicIpTrustDetail) ? s.PublicIpTrustDetail : "";

            // Client-side SupplyChainTrustGate fallback (ensures immediate WAN IP + City/State GeoIP even before background service probe completes)
            if ((string.IsNullOrEmpty(pubIp) || (string.IsNullOrEmpty(pubCity) && string.IsNullOrEmpty(pubRegion))) && !_suppressOsTrayIcons)
            {
                string bindSig = (localIp ?? "") + "|" + (s.VpnTunnelDetected ? (s.VpnAdapterName ?? "VPN") : "NOVPN");
                bool bindChanged = !string.Equals(bindSig, _lastClientPublicIpBindSig, StringComparison.OrdinalIgnoreCase);
                double mins = (DateTime.UtcNow - _lastClientPublicIpProbeUtc).TotalMinutes;
                if ((bindChanged && mins >= 0.1) || mins >= 5.0 || (_clientPublicIpConsensus == null && mins >= 0.05))
                {
                    ScheduleClientPublicIpProbe(localIp, s.Policy, false);
                }

                PublicIpConsensusResult cRes = _clientPublicIpConsensus;
                if (cRes != null && cRes.Ok)
                {
                    if (string.IsNullOrEmpty(pubIp)) pubIp = cRes.PublicIp;
                    if (string.Equals(pubIp, cRes.PublicIp, StringComparison.OrdinalIgnoreCase))
                    {
                        if (string.IsNullOrEmpty(pubCity)) pubCity = cRes.City ?? "";
                        if (string.IsNullOrEmpty(pubRegion)) pubRegion = cRes.RegionState ?? "";
                        if (string.IsNullOrEmpty(pubRegionCode)) pubRegionCode = cRes.RegionCode ?? "";
                        if (string.IsNullOrEmpty(pubCc)) pubCc = cRes.CountryCode;
                        if (string.IsNullOrEmpty(pubCountry)) pubCountry = cRes.CountryName;
                        if (string.IsNullOrEmpty(pubOrg)) pubOrg = cRes.ProviderOrg;
                        if (string.IsNullOrEmpty(trustBadge)) trustBadge = cRes.TrustBadge;
                        if (string.IsNullOrEmpty(trustDetail)) trustDetail = cRes.GateAuditDetail;
                    }
                }
                else if (cRes != null && string.IsNullOrEmpty(pubIp) && !string.IsNullOrEmpty(cRes.TrustBadge))
                {
                    trustBadge = cRes.TrustBadge;
                    trustDetail = cRes.GateAuditDetail;
                }
            }

            if (!string.IsNullOrEmpty(pubIp) && pubIp != "LOCKED")
            {
                string locDisp = PublicIpConsensusResult.FormatCompactLocationDisplay(pubCity, pubRegion, pubRegionCode, pubCc, pubCountry);
                string geoPart = !string.IsNullOrEmpty(locDisp) ? (" · " + locDisp) : "";
                _expWanText.Text = pubIp + geoPart;
                _expWanText.Foreground = WidgetTheme.BrushTextPrimary;
                if (_expWanBtn != null)
                {
                    string fullLocLine = PublicIpConsensusResult.FormatCompactLocationDisplay(pubCity, pubRegion, "", pubCc, pubCountry);
                    if (!string.IsNullOrEmpty(pubCountry) && fullLocLine.IndexOf(pubCountry, StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        fullLocLine = string.IsNullOrEmpty(fullLocLine) ? pubCountry : (fullLocLine + " — " + pubCountry);
                    }
                    _expWanBtn.BorderBrush = WidgetTheme.BrushBorderBright;
                    _expWanBtn.ToolTip = string.Format(
                        "Public WAN IP: {0}\nLocation: {1}{2}\nSupply-Chain Gate: {3}\n{4}\nClick to re-verify across independent HTTPS providers",
                        pubIp,
                        string.IsNullOrEmpty(fullLocLine) ? "—" : fullLocLine,
                        string.IsNullOrEmpty(pubOrg) ? "" : ("  [" + pubOrg + "]"),
                        string.IsNullOrEmpty(trustBadge) ? "VERIFIED" : trustBadge,
                        string.IsNullOrEmpty(trustDetail) ? "Offline WSPGEO01 Canary Gate PASS" : trustDetail);
                }
            }
            else
            {
                _expWanText.Text = string.Equals(trustBadge, "OFFLINE", StringComparison.OrdinalIgnoreCase)
                    ? "Offline / No WAN"
                    : (string.Equals(trustBadge, "QUORUM CONFLICT", StringComparison.OrdinalIgnoreCase) || string.Equals(trustBadge, "GATE BLOCKED", StringComparison.OrdinalIgnoreCase)
                        ? ("Blocked (" + trustBadge + ")")
                        : "Verifying...");
                _expWanText.Foreground = (trustBadge != null && (trustBadge.Contains("CONFLICT") || trustBadge.Contains("BLOCKED")))
                    ? WidgetTheme.BrushAmberBright
                    : WidgetTheme.BrushTextSecondary;
                if (_expWanBtn != null)
                {
                    _expWanBtn.ToolTip = "Public WAN IP & Offline GeoIP Supply-Chain Gate: " +
                        (!string.IsNullOrEmpty(trustDetail) ? trustDetail : "Querying independent HTTPS providers...");
                }
            }
        }

        private void ScheduleClientPublicIpProbe(string localIp, SecurityPolicyConfig pol, bool notifyFooterOnDone)
        {
            if (System.Threading.Interlocked.Exchange(ref _clientPublicIpProbeInFlight, 1) == 1) return;
            _lastClientPublicIpProbeUtc = DateTime.UtcNow;
            _lastClientPublicIpBindSig = (localIp ?? "") + "|" + (_lastSnapshot != null && _lastSnapshot.VpnTunnelDetected ? (_lastSnapshot.VpnAdapterName ?? "VPN") : "NOVPN");

            System.Threading.ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    if (_clientFallbackGeoDb == null)
                    {
                        string geoPath = System.IO.Path.Combine(_baseDir, "data", "geoip.bin");
                        if (File.Exists(geoPath))
                        {
                            _clientFallbackGeoDb = GeoIpDatabase.Load(geoPath);
                        }
                    }

                    PublicIpConsensusResult res = SupplyChainTrustGate.ResolvePublicIpWithSupplyChainGate(_clientFallbackGeoDb, pol);
                    if (res != null)
                    {
                        if (res.Ok || _clientPublicIpConsensus == null || !_clientPublicIpConsensus.Ok)
                        {
                            _clientPublicIpConsensus = res;
                        }
                        Dispatcher.BeginInvoke(new Action(delegate
                        {
                            if (_lastSnapshot != null)
                            {
                                UpdateTopHeaderPublicWanPill(_lastSnapshot, ResolveLocalInterfaceIp(_lastSnapshot));
                            }
                            if (notifyFooterOnDone && res != null)
                            {
                                string locLbl = res.Ok
                                    ? PublicIpConsensusResult.FormatCompactLocationDisplay(res.City, res.RegionState, res.RegionCode, res.CountryCode, res.CountryName)
                                    : "";
                                SetFooterNotice(res.Ok
                                    ? string.Format("Public WAN IP verified: {0} · {1} [{2}]", res.PublicIp, locLbl, res.TrustBadge)
                                    : ("Public WAN IP check: " + res.GateAuditDetail));
                            }
                        }));
                    }
                }
                catch { }
                finally
                {
                    System.Threading.Interlocked.Exchange(ref _clientPublicIpProbeInFlight, 0);
                }
            });
        }

        private void ApplyGridsFromSnapshot()
        {
            ApplyGridsFromSnapshot(false);
        }

        private void ApplyGridsFromSnapshot(bool forceBypassPause)
        {
            if (_lastSnapshot == null) return;
            if (_pauseLiveTables && !forceBypassPause && (_activeTabIndex == 0 || _activeTabIndex == 1 || _activeTabIndex == 7))
            {
                return;
            }
            string q = (_searchBox != null ? _searchBox.Text : "") ?? "";
            q = q.Trim();

            if (_activeTabIndex == 0 && _liveGrid != null)
            {
                List<ConnectionRecord> src = _lastSnapshot.ActiveConnections ?? new List<ConnectionRecord>();
                for (int i = 0; i < src.Count; i++)
                {
                    if (src[i] != null) CountryCatalog.ReconcileTrustedDomainVerdict(src[i]);
                }
                List<ConnectionRecord> list = src;
                if (!string.IsNullOrEmpty(q))
                {
                    list = new List<ConnectionRecord>();
                    for (int i = 0; i < src.Count; i++)
                    {
                        ConnectionRecord c = src[i];
                        if (MatchesQuery(q, c.ProcessDisplay, c.SourceEndpoint, c.DestinationEndpoint, c.Domain, c.DomainDisplay, c.CertStatus, c.TlsCertBadge, c.RemoteIp, c.CountryCode, c.CountryName, c.ProviderOrg, c.FirewallProfile, c.InterfaceName, c.Verdict))
                            list.Add(c);
                    }
                }
                SyncLiveConnectionsSmooth(list);
            }
            else if (_activeTabIndex == 1 && _blockedGrid != null)
            {
                List<FirewallEventRecord> src = _lastSnapshot.RecentBlockedEvents ?? new List<FirewallEventRecord>();
                string dirMode = BlockedDirFilters[_blockedDirIdx];
                List<FirewallEventRecord> list = new List<FirewallEventRecord>(src.Count);
                for (int i = 0; i < src.Count; i++)
                {
                    FirewallEventRecord b = src[i];
                    if (b == null) continue;
                    if (!_showAckedBlockedHistory && b.IsAcked) continue;
                    if (dirMode != "ALL" && !string.Equals(b.Direction, dirMode, StringComparison.OrdinalIgnoreCase)) continue;
                    if (!string.IsNullOrEmpty(q) && !MatchesQuery(q, b.ProcessDisplay, b.SourceEndpoint, b.DestinationEndpoint, b.Domain, b.RemoteIp, b.CountryCode, b.CountryName, b.FirewallProfile, b.InterfaceName, b.Reason, b.Direction))
                        continue;
                    list.Add(b);
                }
                SyncBlockedEventsSmooth(list);
            }
            else if (_activeTabIndex == 7 && _lanGrid != null)
            {
                List<LanPeerRecord> lanSrc = _lastSnapshot.ActiveLanPeers ?? new List<LanPeerRecord>();
                List<LanPeerRecord> lanRows = new List<LanPeerRecord>(lanSrc.Count);
                int physCount = 0;
                int vmCount = 0;
                for (int i = 0; i < lanSrc.Count; i++)
                {
                    LanPeerRecord p = lanSrc[i];
                    if (p == null) continue;
                    if (p.ScopeBadge == "CONTAINER / VM") vmCount++;
                    else physCount++;
                    if (!string.IsNullOrEmpty(q) && !MatchesQuery(q, p.PeerIp, p.MacAddress, p.ScopeBadge, p.NeighborState, p.ActiveServices, p.ProcessSummary, p.InterfaceName, p.FirewallProfile, p.Verdict))
                        continue;
                    p.IsRowChecked = !string.IsNullOrEmpty(p.SelectionKey) && _checkedLanKeys.Contains(p.SelectionKey);
                    lanRows.Add(p);
                }
                if (_lanSummaryText != null)
                {
                    _lanSummaryText.Text = string.Format(
                        "Local Network & Virtual Switches — {0} Physical LAN Peer(s)  ·  {1} Container / VM Endpoint(s)  (Active Sockets + ARP Neighbors · Symmetric WFP Permits Active)",
                        physCount, vmCount);
                }
                BindGridPreservingSort(_lanGrid, lanRows);
                UpdateTableCheckedCountBadge(lanRows, _lanCheckedCountBadge);
            }
            else if (_activeTabIndex == 8 && _ignoredGrid != null)
            {
                List<IgnoreRuleEntry> igSrc = (_lastSnapshot.Policy != null && _lastSnapshot.Policy.IgnoredRules != null)
                    ? _lastSnapshot.Policy.IgnoredRules
                    : new List<IgnoreRuleEntry>();
                List<IgnoreRuleEntry> igRows = new List<IgnoreRuleEntry>(igSrc.Count);
                for (int i = 0; i < igSrc.Count; i++)
                {
                    IgnoreRuleEntry ir = igSrc[i];
                    if (ir == null) continue;
                    if (!string.IsNullOrEmpty(q) && !MatchesQuery(q, ir.Id, ir.Scope, ir.ProcessName, ir.TargetValue, ir.Note))
                        continue;
                    igRows.Add(ir);
                }
                if (_ignoredSummaryText != null)
                {
                    _ignoredSummaryText.Text = string.Format(
                        "Ignored UI Noise Rules ({0} rule(s) · {1} live + {2} blocked row(s) hidden from HUD) — 100% of Kernel WFP Enforcement & Disk Audit Logging Remain Active",
                        igSrc.Count,
                        _lastSnapshot.IgnoredActiveConnectionsCount,
                        _lastSnapshot.IgnoredBlockedEventsCount);
                }
                BindGridPreservingSort(_ignoredGrid, igRows);
            }
            else if (_activeTabIndex == 2 && _loggingGrid != null)
            {
                SetLoggingShowcaseRows(_currentLogResults, null, null, _loggingShowcaseLocked);
            }
            else if (_activeTabIndex == 3 && _countryGrid != null && _lastSnapshot.Policy != null)
            {
                HashSet<string> customCountrySet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (_lastSnapshot.Policy.CustomRegions != null)
                {
                    for (int i = 0; i < _lastSnapshot.Policy.CustomRegions.Count; i++)
                    {
                        CustomRegionPolicy cr = _lastSnapshot.Policy.CustomRegions[i];
                        if (cr != null && string.Equals(cr.Kind, "Country", StringComparison.OrdinalIgnoreCase))
                        {
                            customCountrySet.Add(cr.Code);
                        }
                    }
                }

                IList<CountryMeta> catalog = CountryCatalog.GetCatalog();
                HashSet<string> seenIso = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                List<CountryPolicyRow> rows = new List<CountryPolicyRow>(catalog.Count + customCountrySet.Count);

                // Show operator-added custom countries right at the top first!
                if (_lastSnapshot.Policy.CustomRegions != null)
                {
                    for (int i = 0; i < _lastSnapshot.Policy.CustomRegions.Count; i++)
                    {
                        CustomRegionPolicy cr = _lastSnapshot.Policy.CustomRegions[i];
                        if (cr == null || !string.Equals(cr.Kind, "Country", StringComparison.OrdinalIgnoreCase)) continue;
                        seenIso.Add(cr.Code);
                        CountryMeta meta = CountryCatalog.Lookup(cr.Code);
                        bool blocked = cr.Enabled;
                        string actLbl = blocked ? "BLOCKED (Custom)" : "DISABLED (Tracked)";
                        if (!string.IsNullOrEmpty(q) && !MatchesQuery(q, cr.Code, cr.Name, meta.Name, "Custom Added", actLbl))
                            continue;
                        rows.Add(new CountryPolicyRow
                        {
                            Code = cr.Code,
                            Name = meta.Name != cr.Code ? meta.Name : cr.Name,
                            GroupLabel = "Custom Operator Policy",
                            DefaultPolicyLabel = "Custom Added (Removable)",
                            ActiveStatusLabel = actLbl,
                            IsBlocked = blocked,
                            IsFveyAlly = false,
                            IsCustomAdded = true
                        });
                    }
                }

                for (int i = 0; i < catalog.Count; i++)
                {
                    CountryMeta m = catalog[i];
                    if (m.Code == "LAN" || seenIso.Contains(m.Code)) continue;
                    bool blocked = _lastSnapshot.Policy.IsCountryBlocked(m.Code);
                    string grpLabel = m.Group == RegionGroup.FveyAlly
                        ? "FVEY Ally / US Territory"
                        : CountryCatalog.GroupShortLabel(m.Group);
                    string defLbl = m.DefaultBlocked ? "Built-In Auto-Block (Protected)" : "Built-In Tracked (Protected)";
                    string actLbl = blocked ? "BLOCKED" : "TRACKED ONLY";

                    if (!string.IsNullOrEmpty(q) && !MatchesQuery(q, m.Code, m.Name, grpLabel, actLbl))
                        continue;

                    rows.Add(new CountryPolicyRow
                    {
                        Code = m.Code,
                        Name = m.Name,
                        GroupLabel = grpLabel,
                        DefaultPolicyLabel = defLbl,
                        ActiveStatusLabel = actLbl,
                        IsBlocked = blocked,
                        IsFveyAlly = m.Group == RegionGroup.FveyAlly,
                        IsCustomAdded = false
                    });
                }
                BindGridPreservingSort(_countryGrid, rows);
            }
            else if (_activeTabIndex == 4 && _allowGrid != null && _lastSnapshot.Policy != null)
            {
                DateTime nowUtc = DateTime.UtcNow;
                List<AllowlistRow> arows = new List<AllowlistRow>();
                AppendRuleRows(arows, _lastSnapshot.Policy.Blocklist, "BLOCK", nowUtc, q);
                AppendRuleRows(arows, _lastSnapshot.Policy.Allowlist, "ALLOW", nowUtc, q);
                BindGridPreservingSort(_allowGrid, arows);
            }
        }

        private static void AppendRuleRows(List<AllowlistRow> sink, List<AllowlistEntry> list, string actionPrefix, DateTime nowUtc, string q)
        {
            if (list == null) return;
            for (int i = 0; i < list.Count; i++)
            {
                AllowlistEntry e = list[i];
                if (e == null || e.IsExpired(nowUtc)) continue;
                string exp = "Permanent";
                if (!string.IsNullOrEmpty(e.ExpiresUtcIso))
                {
                    DateTime dt;
                    if (DateTime.TryParse(e.ExpiresUtcIso, null, DateTimeStyles.RoundtripKind, out dt))
                    {
                        int minsLeft = (int)Math.Max(1, Math.Ceiling((dt.ToUniversalTime() - nowUtc).TotalMinutes));
                        exp = "Expires in " + minsLeft + "m";
                    }
                }
                string ruleLabel = actionPrefix + " · " + e.Kind;
                if (!string.IsNullOrEmpty(q) && !MatchesQuery(q, e.Id, ruleLabel, e.Value, exp, e.Note))
                    continue;

                sink.Add(new AllowlistRow
                {
                    Id = e.Id,
                    Kind = ruleLabel,
                    Value = e.Value,
                    ExpiryLabel = exp,
                    Note = e.Note
                });
            }
        }

        private static bool MatchesQuery(string q, params string[] fields)
        {
            for (int i = 0; i < fields.Length; i++)
            {
                if (!string.IsNullOrEmpty(fields[i]) && fields[i].IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0)
                    return true;
            }
            return false;
        }

        private static string ResolveLocalInterfaceIp(TelemetrySnapshot s)
        {
            if (s == null) return "";
            if (!string.IsNullOrEmpty(s.ActiveInterfaceIp) && s.ActiveInterfaceIp != "—")
            {
                return s.ActiveInterfaceIp.Trim();
            }
            if (s.ActiveConnections != null)
            {
                for (int i = 0; i < s.ActiveConnections.Count; i++)
                {
                    ConnectionRecord c = s.ActiveConnections[i];
                    if (c == null) continue;
                    string ep = string.Equals(c.Direction, "IN", StringComparison.OrdinalIgnoreCase)
                        ? c.DestinationEndpoint
                        : c.SourceEndpoint;
                    string candidate = ExtractEndpointHost(ep);
                    if (!string.IsNullOrEmpty(candidate) &&
                        !candidate.StartsWith("127.") &&
                        candidate != "0.0.0.0" &&
                        candidate != "::1" &&
                        candidate != "::")
                    {
                        return candidate;
                    }
                }
            }
            return "";
        }

        private static string ExtractEndpointHost(string endpoint)
        {
            if (string.IsNullOrEmpty(endpoint)) return "";
            string t = endpoint.Trim();
            if (t.StartsWith("["))
            {
                int close = t.IndexOf(']');
                if (close > 1) return t.Substring(1, close - 1);
            }
            int lastColon = t.LastIndexOf(':');
            if (lastColon > 0 && t.IndexOf(':') == lastColon)
            {
                return t.Substring(0, lastColon);
            }
            return t;
        }

        private void RedrawAllSparklines()
        {
        }

        private static void DrawSparklineOnCanvas(Canvas canvas, Polyline allowLine, Polyline blockLine, int[] allowed, int[] blocked)
        {
            if (canvas == null || allowed == null || blocked == null || allowed.Length < 2) return;
            double w = WidgetTheme.ClampSafe(canvas.ActualWidth, 10, 2000);
            double h = WidgetTheme.ClampSafe(canvas.ActualHeight, 10, 400);

            int maxVal = 4;
            for (int i = 0; i < allowed.Length; i++)
            {
                if (allowed[i] > maxVal) maxVal = allowed[i];
                if (blocked[i] > maxVal) maxVal = blocked[i];
            }

            PointCollection allowPts = new PointCollection(allowed.Length);
            PointCollection blockPts = new PointCollection(blocked.Length);
            double stepX = w / (allowed.Length - 1);

            for (int i = 0; i < allowed.Length; i++)
            {
                double x = i * stepX;
                double ay = h - 2 - ((allowed[i] / (double)maxVal) * (h - 5));
                double by = h - 2 - ((blocked[i] / (double)maxVal) * (h - 5));
                allowPts.Add(new Point(x, WidgetTheme.ClampSafe(ay, 2, h - 2)));
                blockPts.Add(new Point(x, WidgetTheme.ClampSafe(by, 2, h - 2)));
            }

            allowLine.Points = allowPts;
            blockLine.Points = blockPts;
        }

        public void SetFooterNotice(string msg)
        {
            if (_footerLeftText != null && !string.IsNullOrEmpty(msg))
            {
                _footerLeftText.Text = msg;
            }
        }

        private void OnDragSurfaceMouseDown(object sender, MouseButtonEventArgs e)
        {
            if (_isFullScreen) return;
            if (e.ChangedButton == MouseButton.Left && e.ButtonState == MouseButtonState.Pressed)
            {
                try { DragMove(); } catch { }
            }
        }

        public void SetLogPinShowcaseState(bool pinned, bool expanded)
        {
            _isLogFilterPinned = pinned;
            _isLogFilterExpanded = expanded;
            SyncLogFilterPinState();
        }

        public void SaveRenderedPng(string filePath)
        {
            UpdateLayout();
            int pxW = (int)Math.Max(120, Math.Round(ActualWidth));
            int pxH = (int)Math.Max(24, Math.Round(ActualHeight));

            RenderTargetBitmap rtb = new RenderTargetBitmap(pxW, pxH, 96, 96, PixelFormats.Pbgra32);
            rtb.Render(_outerBorder);

            PngBitmapEncoder enc = new PngBitmapEncoder();
            enc.Frames.Add(BitmapFrame.Create(rtb));
            string dir = System.IO.Path.GetDirectoryName(filePath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
            using (FileStream fs = new FileStream(filePath, FileMode.Create, FileAccess.Write))
            {
                enc.Save(fs);
            }
        }

        public byte[] CaptureFullDashboardPngThreadSafe(string requestedView)
        {
            if (Dispatcher.CheckAccess())
            {
                return CaptureFullDashboardPngOnDispatcher(requestedView);
            }
            byte[] pngResult = null;
            Dispatcher.Invoke(DispatcherPriority.Send, new Action(delegate
            {
                pngResult = CaptureFullDashboardPngOnDispatcher(requestedView);
            }));
            return pngResult;
        }

        public byte[] CaptureFullDashboardPngOnDispatcher(string requestedView)
        {
            string norm = (requestedView ?? "dashboard").Trim().ToLowerInvariant();
            int prevTab = _activeTabIndex;
            int prevForensicSub = _trafficSubViewIndex;
            bool wasBanner = _isBannerMode;
            bool wasHidden = _isHiddenInTray || !IsVisible;
            bool wasMinimized = (WindowState == WindowState.Minimized);
            bool needsOffscreenExpand = wasBanner || wasHidden || wasMinimized;

            WindowState savedWinState = WindowState;
            double savedLeft = Left;
            double savedTop = Top;
            double savedWidth = Width;
            double savedHeight = Height;
            double savedMinW = MinWidth;
            double savedMinH = MinHeight;
            double savedMaxW = MaxWidth;
            double savedMaxH = MaxHeight;
            bool savedTopmost = Topmost;
            CornerRadius savedCornerRadius = _outerBorder != null ? _outerBorder.CornerRadius : new CornerRadius(10);
            Thickness savedBorderThickness = _outerBorder != null ? _outerBorder.BorderThickness : new Thickness(2.2);

            double renderW = (!needsOffscreenExpand && ActualWidth >= 960)
                ? ActualWidth
                : Math.Max(1640.0, _savedExpandedWidth >= 960 ? _savedExpandedWidth : 1640.0);
            double renderH = (!needsOffscreenExpand && ActualHeight >= 560)
                ? ActualHeight
                : Math.Max(880.0, _savedExpandedHeight >= 560 ? _savedExpandedHeight : 880.0);

            _suppressSizeTracking = true;
            try
            {
                if (needsOffscreenExpand)
                {
                    // Expand off-screen so WPF's root ContextLayoutManager measures and arranges the full 1640x880+
                    // dashboard instead of clipping _outerBorder back down to the ~680x42 Always-on-Top compact banner
                    // (without flashing a full-screen window on the operator's physical desktop).
                    _isBannerMode = false;
                    Topmost = false;
                    if (wasMinimized)
                    {
                        WindowState = WindowState.Normal;
                    }
                    Left = -32000.0;
                    Top = -32000.0;
                    MinWidth = 0;
                    MinHeight = 0;
                    MaxWidth = double.PositiveInfinity;
                    MaxHeight = double.PositiveInfinity;
                    Width = renderW;
                    Height = renderH;
                    if (_outerBorder != null)
                    {
                        _outerBorder.CornerRadius = new CornerRadius(10);
                        _outerBorder.BorderThickness = new Thickness(2.2);
                    }
                    _bannerRoot.Visibility = Visibility.Collapsed;
                    _expandedRoot.Visibility = Visibility.Visible;
                }

                if (_outerBorder != null)
                {
                    _outerBorder.Width = renderW;
                    _outerBorder.Height = renderH;
                }

                if (norm == "all" || norm == "allscreens" || norm == "full" || norm == "overview" || norm == "alltabs")
                {
                    // Render 4 key dashboard screens into a crisp 2x2 Full-Dashboard Multi-Screen Overview!
                    int fourthPanelTab = IsLlmDashboardUiVisible ? 11 : 4;
                    string fourthLabel = IsLlmDashboardUiVisible ? "LLM DEFENSE & AGENTS" : "ALLOWLIST & SYSTEM";

                    BitmapSource p0 = RenderSingleDashboardViewBitmap("live", renderW, renderH);
                    BitmapSource p1 = RenderSingleDashboardViewBitmap("blocked", renderW, renderH);
                    BitmapSource p2 = RenderSingleDashboardViewBitmap("worldmap", renderW, renderH);
                    BitmapSource p3 = RenderSingleDashboardViewBitmap(fourthPanelTab == 11 ? "llm" : "allowlist", renderW, renderH);

                    int tileW = (int)Math.Round(renderW);
                    int tileH = (int)Math.Round(renderH);
                    int pad = 16;
                    int hdrH = 48;
                    int totalW = tileW * 2 + pad * 3;
                    int totalH = hdrH + tileH * 2 + pad * 3;

                    DrawingVisual dv = new DrawingVisual();
                    using (DrawingContext dc = dv.RenderOpen())
                    {
                        dc.DrawRectangle(new SolidColorBrush(Color.FromRgb(9, 13, 20)), null, new Rect(0, 0, totalW, totalH));
                        FormattedText hdrTxt = new FormattedText(
                            "WINSECUREPC v" + AppConstants.Version + " — FULL MULTI-SCREEN DASHBOARD OVERVIEW  (LIVE · BLOCKED · WORLD GEOLOCATION · " + fourthLabel + ")",
                            CultureInfo.InvariantCulture,
                            FlowDirection.LeftToRight,
                            new Typeface(WidgetTheme.FontMono, FontStyles.Normal, FontWeights.Bold, FontStretches.Normal),
                            18.0,
                            WidgetTheme.BrushCyan,
                            1.0);
                        dc.DrawText(hdrTxt, new Point(pad + 4, 14));

                        Pen tileBorder = new Pen(WidgetTheme.BrushBorderBright, 2.0);
                        Rect r0 = new Rect(pad, hdrH + pad, tileW, tileH);
                        Rect r1 = new Rect(pad * 2 + tileW, hdrH + pad, tileW, tileH);
                        Rect r2 = new Rect(pad, hdrH + pad * 2 + tileH, tileW, tileH);
                        Rect r3 = new Rect(pad * 2 + tileW, hdrH + pad * 2 + tileH, tileW, tileH);

                        if (p0 != null) { dc.DrawImage(p0, r0); dc.DrawRectangle(null, tileBorder, r0); }
                        if (p1 != null) { dc.DrawImage(p1, r1); dc.DrawRectangle(null, tileBorder, r1); }
                        if (p2 != null) { dc.DrawImage(p2, r2); dc.DrawRectangle(null, tileBorder, r2); }
                        if (p3 != null) { dc.DrawImage(p3, r3); dc.DrawRectangle(null, tileBorder, r3); }
                    }

                    RenderTargetBitmap comp = new RenderTargetBitmap(totalW, totalH, 96, 96, PixelFormats.Pbgra32);
                    comp.Render(dv);
                    return EncodeBitmapSourceToPng(comp);
                }

                BitmapSource single = RenderSingleDashboardViewBitmap(norm, renderW, renderH);
                return EncodeBitmapSourceToPng(single);
            }
            finally
            {
                try
                {
                    if (_outerBorder != null)
                    {
                        _outerBorder.Width = double.NaN;
                        _outerBorder.Height = double.NaN;
                    }

                    if (_trafficSubViewIndex != prevForensicSub)
                    {
                        SwitchTrafficAnalysisSubView(prevForensicSub, false);
                    }
                    SelectTab(prevTab);

                    if (wasBanner)
                    {
                        _isBannerMode = true;
                        if (_outerBorder != null)
                        {
                            _outerBorder.CornerRadius = savedCornerRadius;
                            _outerBorder.BorderThickness = savedBorderThickness;
                        }
                        _expandedRoot.Visibility = Visibility.Collapsed;
                        _bannerRoot.Visibility = Visibility.Visible;
                        Topmost = true;
                        UpdateBannerAutoSizeAndBounds(false);
                        UpdateLayout();
                    }
                    else if (needsOffscreenExpand)
                    {
                        if (_outerBorder != null)
                        {
                            _outerBorder.CornerRadius = savedCornerRadius;
                            _outerBorder.BorderThickness = savedBorderThickness;
                        }
                        MinWidth = 0;
                        MinHeight = 0;
                        MaxWidth = savedMaxW;
                        MaxHeight = savedMaxH;
                        if (!double.IsNaN(savedWidth) && savedWidth > 0) Width = savedWidth;
                        if (!double.IsNaN(savedHeight) && savedHeight > 0) Height = savedHeight;
                        MinWidth = savedMinW;
                        MinHeight = savedMinH;
                        if (!double.IsNaN(savedLeft)) Left = savedLeft;
                        if (!double.IsNaN(savedTop)) Top = savedTop;
                        Topmost = savedTopmost;
                        if (wasMinimized)
                        {
                            WindowState = savedWinState;
                        }
                    }
                    else
                    {
                        _outerBorder.InvalidateMeasure();
                        UpdateLayout();
                    }
                }
                catch { }
                _suppressSizeTracking = false;
            }
        }

        private BitmapSource RenderSingleDashboardViewBitmap(string normView, double renderW, double renderH)
        {
            ApplyRequestedDashboardRouteForCapture(normView);
            Size targetSize = new Size(renderW, renderH);
            if (_outerBorder != null)
            {
                _outerBorder.Width = renderW;
                _outerBorder.Height = renderH;
            }
            UpdateLayout();
            _outerBorder.Measure(targetSize);
            _outerBorder.Arrange(new Rect(0, 0, renderW, renderH));
            _outerBorder.UpdateLayout();

            int pxW = (int)Math.Max(320, Math.Round(renderW));
            int pxH = (int)Math.Max(200, Math.Round(renderH));
            RenderTargetBitmap rtb = new RenderTargetBitmap(pxW, pxH, 96, 96, PixelFormats.Pbgra32);
            rtb.Render(_outerBorder);
            rtb.Freeze();
            return rtb;
        }

        private void ApplyRequestedDashboardRouteForCapture(string norm)
        {
            if (string.IsNullOrEmpty(norm) || norm == "current" || norm == "screenshot")
            {
                return;
            }
            if (norm == "dashboard" || norm == "main" || norm == "executive")
            {
                SelectTab(13);
                return;
            }
            if (norm == "sandbox" || norm == "honeypot")
            {
                SelectTab(12);
                if (_threatVaultWorkspace != null)
                {
                    _threatVaultWorkspace.SwitchSubPage(4);
                    try
                    {
                        IpcResponse tvr = SendPriorityBackendCommandOffLock(new IpcRequest { Command = "GET_THREAT_VAULT_OVERVIEW" }, 2000);
                        if (tvr != null && tvr.Ok && tvr.ThreatVaultReport != null)
                        {
                            _threatVaultWorkspace.ApplyOverviewReport(tvr.ThreatVaultReport);
                        }
                    }
                    catch { }
                }
                return;
            }
            if (norm == "live" || norm == "connections") { SelectTab(0); return; }
            if (norm == "blocked" || norm == "blocks") { SelectTab(1); return; }
            if (norm == "logging" || norm == "logs") { SelectTab(2); return; }
            if (norm == "policies" || norm == "regions" || norm == "fvey" || norm == "geo") { SelectTab(3); return; }
            if (norm == "allowlist" || norm == "system") { SelectTab(4); return; }
            if (norm == "about") { SelectTab(6); return; }
            if (norm == "lan" || norm == "localnet") { SelectTab(7); return; }
            if (norm == "ignored") { SelectTab(8); return; }
            if (norm == "settings") { SelectTab(10); return; }
            if (norm == "llm")
            {
                SelectTab(11);
                try
                {
                    if (_llmWorkspace != null)
                    {
                        IpcResponse lr = SendPriorityBackendCommandOffLock(new IpcRequest { Command = "GET_LLM_OVERVIEW" }, 2000);
                        if (lr != null && lr.Ok && lr.LlmReport != null)
                        {
                            _llmWorkspace.ApplyOverviewReport(lr.LlmReport);
                        }
                    }
                }
                catch { }
                return;
            }
            if (norm == "threatvault" || norm == "vault")
            {
                SelectTab(12);
                try
                {
                    if (_threatVaultWorkspace != null)
                    {
                        IpcResponse tvr = SendPriorityBackendCommandOffLock(new IpcRequest { Command = "GET_THREAT_VAULT_OVERVIEW" }, 2000);
                        if (tvr != null && tvr.Ok && tvr.ThreatVaultReport != null)
                        {
                            _threatVaultWorkspace.ApplyOverviewReport(tvr.ThreatVaultReport);
                        }
                    }
                }
                catch { }
                return;
            }

            if (norm == "forensics" || norm == "flow" || norm == "processmap")
            {
                SelectTab(5);
                SwitchTrafficAnalysisSubView(0, false);
                return;
            }
            if (norm == "local" || norm == "access" || norm == "localsystem")
            {
                SelectTab(5);
                SwitchTrafficAnalysisSubView(1, false);
                return;
            }
            if (norm == "datatracker" || norm == "transfers")
            {
                SelectTab(5);
                SwitchTrafficAnalysisSubView(2, false);
                return;
            }
            if (norm == "worldmap" || norm == "calendar" || norm == "actors" || norm == "heatmap" || norm == "exposure")
            {
                SelectTab(5);
                SwitchTrafficAnalysisSubView(3, false);
                if (_forensicHeatmapsWorkspace != null)
                {
                    if (!_forensicHeatmapsWorkspace.HasLoadedReport && !_forensicHeatmapsShowcaseLocked)
                    {
                        try
                        {
                            _forensicHeatmapsWorkspace.ExecuteQueryNow();
                        }
                        catch { }
                    }

                    int hmIdx = norm == "worldmap" ? 0
                        : (norm == "calendar" ? 1
                        : (norm == "actors" ? 2 : 3));
                    _forensicHeatmapsWorkspace.SelectHeatmapMode(hmIdx);
                }
            }
        }

        private static byte[] EncodeBitmapSourceToPng(BitmapSource src)
        {
            if (src == null) return null;
            PngBitmapEncoder enc = new PngBitmapEncoder();
            enc.Frames.Add(BitmapFrame.Create(src));
            using (MemoryStream ms = new MemoryStream())
            {
                enc.Save(ms);
                return ms.ToArray();
            }
        }

        public void ForceShutdownCleanly()
        {
            _forceExit = true;
            CleanupResourcesOnExit();
            try { Close(); } catch { }
            if (Application.Current != null)
            {
                try { Application.Current.Shutdown(); } catch { }
            }
        }

        private void EvaluateBlockedTrafficFlashTriggers(TelemetrySnapshot s)
        {
            if (s == null || string.Equals(s.EngineMode, "STARTING", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            long maxSeq = 0;
            if (s.RecentBlockedEvents != null)
            {
                for (int i = 0; i < s.RecentBlockedEvents.Count; i++)
                {
                    FirewallEventRecord ev = s.RecentBlockedEvents[i];
                    if (ev != null && ev.Sequence > maxSeq) maxSeq = ev.Sequence;
                }
            }

            if (!_hasBlockCounterBaseline)
            {
                _hasBlockCounterBaseline = true;
                _prevTotalBlockedOutbound = s.TotalBlockedOutbound;
                _prevTotalBlockedInbound = s.TotalBlockedInbound;
                _prevMaxBlockedEventSeq = maxSeq;
                return;
            }

            // Handle service/engine restart gracefully if counters reset below baseline
            if (s.TotalBlockedOutbound < _prevTotalBlockedOutbound || s.TotalBlockedInbound < _prevTotalBlockedInbound)
            {
                _prevTotalBlockedOutbound = s.TotalBlockedOutbound;
                _prevTotalBlockedInbound = s.TotalBlockedInbound;
                _prevMaxBlockedEventSeq = maxSeq;
            }

            bool newOutBlock = s.TotalBlockedOutbound > _prevTotalBlockedOutbound;
            bool newInBlock = s.TotalBlockedInbound > _prevTotalBlockedInbound;

            if (s.RecentBlockedEvents != null && maxSeq > _prevMaxBlockedEventSeq)
            {
                for (int i = 0; i < s.RecentBlockedEvents.Count; i++)
                {
                    FirewallEventRecord ev = s.RecentBlockedEvents[i];
                    if (ev == null || ev.Sequence <= _prevMaxBlockedEventSeq) continue;
                    if (ev.IsOutboundBlock || string.Equals(ev.Direction, "OUT", StringComparison.OrdinalIgnoreCase))
                        newOutBlock = true;
                    else
                        newInBlock = true;
                }
            }

            _prevTotalBlockedOutbound = s.TotalBlockedOutbound;
            _prevTotalBlockedInbound = s.TotalBlockedInbound;
            if (maxSeq > _prevMaxBlockedEventSeq) _prevMaxBlockedEventSeq = maxSeq;

            DateTime nowUtc = DateTime.UtcNow;
            if (newOutBlock)
            {
                _lastOutboundBlockDetectedUtc = nowUtc;
                if (_isBannerMode || _isHiddenInTray)
                {
                    _outboundFlashUntilUtc = nowUtc.AddSeconds(BlockFlashDurationSeconds);
                }
            }
            if (newInBlock)
            {
                _lastInboundBlockDetectedUtc = nowUtc;
                if (_isBannerMode || _isHiddenInTray)
                {
                    _inboundFlashUntilUtc = nowUtc.AddSeconds(BlockFlashDurationSeconds);
                }
            }
        }

        private void ClearMinimizedBlockFlashAlert()
        {
            _outboundFlashUntilUtc = DateTime.MinValue;
            _inboundFlashUntilUtc = DateTime.MinValue;
            if (_bannerFlashTimer != null && _bannerFlashTimer.IsEnabled)
            {
                _bannerFlashTimer.Stop();
            }
            ResetBannerFlashVisualsToCalm();
        }

        private void SyncBannerFlashTimerState(bool resetPhase)
        {
            DateTime nowUtc = DateTime.UtcNow;
            bool flashOut = (_isBannerMode || _isHiddenInTray) && nowUtc < _outboundFlashUntilUtc;
            bool flashIn = (_isBannerMode || _isHiddenInTray) && nowUtc < _inboundFlashUntilUtc;

            if (!flashOut && !flashIn)
            {
                if (_bannerFlashTimer != null && _bannerFlashTimer.IsEnabled)
                {
                    _bannerFlashTimer.Stop();
                }
                ResetBannerFlashVisualsToCalm();
                return;
            }

            if (_bannerFlashTimer != null)
            {
                // Slightly brisker step interval when alternating both Outbound (Crimson) & Inbound (Amber) beats
                TimeSpan targetInterval = (flashOut && flashIn)
                    ? TimeSpan.FromMilliseconds(190)
                    : TimeSpan.FromMilliseconds(220);
                if (_bannerFlashTimer.Interval != targetInterval)
                {
                    _bannerFlashTimer.Interval = targetInterval;
                }
                if (resetPhase || !_bannerFlashTimer.IsEnabled)
                {
                    _bannerFlashTick = -1;
                    OnBannerFlashTick();
                    _bannerFlashTimer.Start();
                }
            }
        }

        public void StepBannerFlashForVerification()
        {
            OnBannerFlashTick();
        }

        private void OnBannerFlashTick()
        {
            DateTime nowUtc = DateTime.UtcNow;
            bool flashOut = (_isBannerMode || _isHiddenInTray) && nowUtc < _outboundFlashUntilUtc;
            bool flashIn = (_isBannerMode || _isHiddenInTray) && nowUtc < _inboundFlashUntilUtc;

            if (!flashOut && !flashIn)
            {
                if (_bannerFlashTimer != null && _bannerFlashTimer.IsEnabled)
                {
                    _bannerFlashTimer.Stop();
                }
                ResetBannerFlashVisualsToCalm();
                return;
            }

            _bannerFlashTick = (_bannerFlashTick + 1) & 0x3FFFFFFF;

            bool outLit = false;
            bool inLit = false;
            if (flashOut && flashIn)
            {
                // Dual-direction strobe: Crimson Red beat -> brief dark gap -> Amber Gold beat -> brief dark gap
                int phase = _bannerFlashTick % 4;
                outLit = (phase == 0);
                inLit = (phase == 2);
            }
            else if (flashOut)
            {
                outLit = (_bannerFlashTick % 2) == 0;
            }
            else if (flashIn)
            {
                inLit = (_bannerFlashTick % 2) == 0;
            }

            // 1. Unified Blocked indicator pill on minimized banner (flashes Crimson on outbound block, Amber on inbound block; Logged & LAN stay calm)
            if (_bannerOutBlockPill != null && _bannerOutBlockVal != null)
            {
                if (outLit)
                {
                    _bannerOutBlockPill.Background = WidgetTheme.BrushCrimsonFlashFill;
                    _bannerOutBlockPill.BorderBrush = WidgetTheme.BrushCrimsonBright;
                    _bannerOutBlockVal.Foreground = WidgetTheme.BrushSoftWhite;
                }
                else if (inLit)
                {
                    _bannerOutBlockPill.Background = WidgetTheme.BrushAmberFlashFill;
                    _bannerOutBlockPill.BorderBrush = WidgetTheme.BrushAmberBright;
                    _bannerOutBlockVal.Foreground = WidgetTheme.BrushFlashDarkText;
                }
                else
                {
                    _bannerOutBlockPill.Background = Brushes.Transparent;
                    _bannerOutBlockPill.BorderBrush = Brushes.Transparent;
                    _bannerOutBlockVal.Foreground = WidgetTheme.BrushCrimsonBright;
                }
            }

            // 3. Outer HUD border, subtle surface glow, banner shield & tray icon pulse in the active block color
            if (outLit)
            {
                if (_isBannerMode && _outerBorder != null)
                {
                    _outerBorder.BorderBrush = WidgetTheme.BrushCrimsonBright;
                    _outerBorder.Background = WidgetTheme.BrushBannerCrimsonTintBg;
                    SetBannerShieldBrush(WidgetTheme.BrushCrimsonBright);
                }
                UpdateTrayVisual(ShieldVisualState.BlockedOutboundAlert);
            }
            else if (inLit)
            {
                if (_isBannerMode && _outerBorder != null)
                {
                    _outerBorder.BorderBrush = WidgetTheme.BrushAmberBright;
                    _outerBorder.Background = WidgetTheme.BrushBannerAmberTintBg;
                    SetBannerShieldBrush(WidgetTheme.BrushAmberBright);
                }
                UpdateTrayVisual(ShieldVisualState.BlockedInboundAlert);
            }
            else
            {
                if (_isBannerMode && _outerBorder != null)
                {
                    _outerBorder.BorderBrush = WidgetTheme.BrushRoyalPurpleOutline;
                    _outerBorder.Background = WidgetTheme.BrushWindowBg;
                    SetBannerShieldBrush(_steadyModeShieldBrush);
                }
                UpdateTrayVisual(_steadyTrayShieldState);
            }
        }

        private void SetBannerShieldBrush(SolidColorBrush targetBrush)
        {
            if (_bannerShieldHost == null || targetBrush == null) return;
            if (!ReferenceEquals(_lastBannerShieldBrush, targetBrush))
            {
                _lastBannerShieldBrush = targetBrush;
                _bannerShieldHost.Content = TrayShieldIconRenderer.CreateVectorShieldGraphic(20, targetBrush);
            }
        }

        private void ResetBannerFlashVisualsToCalm()
        {
            if (_bannerOutBlockPill != null)
            {
                _bannerOutBlockPill.Background = Brushes.Transparent;
                _bannerOutBlockPill.BorderBrush = Brushes.Transparent;
            }
            if (_bannerOutBlockVal != null)
            {
                _bannerOutBlockVal.Foreground = WidgetTheme.BrushCrimsonBright;
            }
            if (_outerBorder != null && !_isCompactAuthWindowMode)
            {
                _outerBorder.Background = WidgetTheme.BrushWindowBg;
                _outerBorder.BorderBrush = WidgetTheme.BrushRoyalPurpleOutline;
            }
            SetBannerShieldBrush(_steadyModeShieldBrush);
            UpdateTrayVisual(_steadyTrayShieldState);
            if (_bannerRoot != null && Math.Abs(UserDisplaySettings.Current.MinimizedBannerBrightnessPct - 100.0) >= 0.5)
            {
                WidgetTheme.ApplyZoneBrushes(_bannerRoot, BrightnessZone.MinimizedBanner);
            }
        }

        private void SyncEmergencyLockdownVisualState(TelemetrySnapshot s)
        {
            if (s == null) return;
            if (_isCompactAuthWindowMode)
            {
                if (_emergencyLockdownBanner != null) _emergencyLockdownBanner.Visibility = Visibility.Collapsed;
                return;
            }
            bool locked = s.EmergencyLockdownActive || (s.Policy != null && s.Policy.EmergencyLockdownActive);
            if (_emergencyStopSignBtn != null)
            {
                WidgetTheme.Update3dEmergencyStopResumeButton(_emergencyStopSignBtn, locked);
            }
            if (_emergencyLockdownBanner != null)
            {
                _emergencyLockdownBanner.Visibility = locked ? Visibility.Visible : Visibility.Collapsed;
                if (_headerBorder != null)
                {
                    _headerBorder.CornerRadius = locked ? new CornerRadius(0) : new CornerRadius(10, 10, 0, 0);
                }
                if (_outerBorder != null && !_isBannerMode)
                {
                    _outerBorder.BorderBrush = locked
                        ? new SolidColorBrush(Color.FromRgb(248, 113, 113))
                        : WidgetTheme.BrushRoyalPurpleOutline;
                }
                if (locked && _emergencyLockdownBannerText != null)
                {
                    string sinceIso = !string.IsNullOrEmpty(s.EmergencyLockdownSinceUtcIso)
                        ? s.EmergencyLockdownSinceUtcIso
                        : (s.Policy != null ? s.Policy.EmergencyLockdownSinceUtcIso : null);
                    string sinceDisplay = !string.IsNullOrEmpty(sinceIso)
                        ? ("   ·   Engaged " + UserDisplaySettings.Current.FormatRecordDateTime(sinceIso, null, sinceIso))
                        : "";
                    _emergencyLockdownBannerText.Text =
                        "EMERGENCY NETWORK LOCKDOWN ACTIVE — ALL WINDOWS FIREWALL TRAFFIC & CONNECTIONS STOPPED" + sinceDisplay;
                }
            }
        }

        private void CleanupResourcesOnExit()
        {
            if (_sessionCaptureServer != null)
            {
                try { _sessionCaptureServer.Dispose(); } catch { }
                _sessionCaptureServer = null;
            }
            UserDisplaySettings.SettingsChanged -= OnUserDisplaySettingsChanged;
            UserDisplaySettings.SurfaceColorsChanged -= OnSurfaceColorsFastChanged;
            DomainInfrastructureResolver.InfrastructureCacheUpdated -= OnDomainInfrastructureCacheUpdated;
            if (_windowSizeSaveTimer != null && _windowSizeSaveTimer.IsEnabled)
            {
                _windowSizeSaveTimer.Stop();
                PersistExpandedWindowBoundsToUserSettings();
            }
            CloseAllAttachedSecondaryWindows();
            if (_uiTimer != null) _uiTimer.Stop();
            if (_bannerFlashTimer != null) _bannerFlashTimer.Stop();
            if (_trayIcon != null)
            {
                try
                {
                    _trayIcon.Visible = false;
                    System.Drawing.Icon ic = _trayIcon.Icon;
                    _trayIcon.Dispose();
                    if (ic != null) ic.Dispose();
                }
                catch { }
                _trayIcon = null;
            }
            System.Threading.ThreadPool.QueueUserWorkItem(delegate
            {
                lock (_backendSync)
                {
                    if (_localEngine != null)
                    {
                        _localEngine.Dispose();
                        _localEngine = null;
                    }
                    if (_localLlmFallback != null)
                    {
                        _localLlmFallback.Dispose();
                        _localLlmFallback = null;
                    }
                }
            });
        }

        private void OnWindowClosing(object sender, CancelEventArgs e)
        {
            if (!_forceExit)
            {
                e.Cancel = true;
                HideToSystemTray();
                return;
            }

            CleanupResourcesOnExit();
        }
    }
}
