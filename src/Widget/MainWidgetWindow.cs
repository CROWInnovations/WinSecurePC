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

    public sealed class MainWidgetWindow : Window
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
        private ConnectionTrackerEngine _localEngine;
        private bool _usingRemoteService;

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
        private Rect _restoreNormalBounds = new Rect(80, 60, 1280, 720);
        private bool _initialAutoWidthApplied;

        private bool _bannerDragPending;
        private Point _bannerDragStartScreenPt;
        private double _savedBannerLeft;
        private double _savedBannerTop;
        private bool _hasSavedBannerPosition;

        private int _activeTabIndex; // 0=Live, 1=Blocked, 2=Logging, 3=Regions/FVEY, 4=Allowlist/System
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

        // Remember user-selected column sort per DataGrid across 1.5s live updates
        private readonly Dictionary<DataGrid, GridSortState> _gridSortStates = new Dictionary<DataGrid, GridSortState>();

        // Root layout containers
        private Border _outerBorder;
        private Grid _bannerRoot;
        private Grid _expandedRoot;

        // Movable Always-on-Top Banner controls (shown on Minimize): [Logo, "FW:", "Active:", "Out:", "In:", "X"]
        private ContentControl _bannerShieldHost;
        private SolidColorBrush _lastBannerShieldBrush;
        private SolidColorBrush _steadyModeShieldBrush = WidgetTheme.BrushEmerald;
        private ShieldVisualState _steadyTrayShieldState = ShieldVisualState.Enforcing;
        private TextBlock _bannerFwVal;
        private TextBlock _bannerActiveVal;
        private Border _bannerOutBlockPill;
        private TextBlock _bannerOutBlockVal;
        private Border _bannerInBlockPill;
        private TextBlock _bannerInBlockVal;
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

        // Expanded Enterprise Header controls
        private ContentControl _expShieldHost;
        private Border _expModeBadge;
        private TextBlock _expModeText;
        private Border _expNicPill;
        private TextBlock _expNicText;
        private Border _expSpeedPill;
        private TextBlock _expRxSpeedText;
        private TextBlock _expTxSpeedText;
        private Border _expProfileBadge;
        private TextBlock _expProfileText;
        private Button _expFullScreenBtn;

        // Expanded 6 Telemetry Cards
        private TextBlock _cardAllowedVal;
        private TextBlock _cardAllowedSub;
        private TextBlock _cardOutBlockVal;
        private TextBlock _cardOutBlockSub;
        private TextBlock _cardInBlockVal;
        private TextBlock _cardInBlockSub;
        private TextBlock _cardPrimaryGeoVal;
        private TextBlock _cardPrimaryGeoSub;
        private TextBlock _cardRegionalGeoVal;
        private TextBlock _cardRegionalGeoSub;
        private Canvas _expSparkCanvas;
        private Polyline _expAllowLine;
        private Polyline _expBlockLine;

        // View tabs + Unified Deck + Tactical Sub-Toolbar (Quick Block + Live Filter + Analyze + Reset Columns + Pause)
        private Button[] _tabButtons;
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
        private readonly ObservableCollection<ConnectionRecord> _liveRows = new ObservableCollection<ConnectionRecord>();

        // Tab 1: Blocked
        private DataGrid _blockedGrid;
        private readonly ObservableCollection<FirewallEventRecord> _blockedRows = new ObservableCollection<FirewallEventRecord>();

        // Tab 2: Logging (with pinned/collapsible Blue Team filter drop-down row)
        private bool _isLogFilterPinned = true;
        private bool _isLogFilterExpanded = true;
        private Border _logFilterExpandedCard;
        private Border _logFilterCollapsedBar;
        private Button _logPinBtn;
        private Button _logHideBtn;
        private TextBox _logFromBox;
        private TextBox _logToBox;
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
        private DataGrid _loggingGrid;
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

        // Tab 5: Traffic Analysis (Split Flow Map + Scrollable Dossier & Breakdown Dock)
        private ForensicsWorkspaceControl _forensicsWorkspace;

        // Tab 9: Access Logging (Multi-Viewpoint Host Access, SSH/RDP & Privilege Topology)
        private AccessFlowWorkspaceControl _accessWorkspace;
        private bool _accessShowcaseLocked;
        private DateTime _lastAccessAutoSyncUtc = DateTime.MinValue;

        // Tab 10: Settings & High-Efficiency Software Logs Manager
        private SettingsWorkspaceControl _settingsWorkspace;
        private bool _settingsShowcaseLocked;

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
        private int _ghCheckInFlight;

        // Tab 1 Blocked: Ack Watermark & Direction Drill-Down state
        private bool _showAckedBlockedHistory = true;
        private CheckBox _chkShowAckedHistory;
        private Button _blockedDirCycleBtn;
        private int _blockedDirIdx;
        private static readonly string[] BlockedDirFilters = new string[] { "ALL", "OUT", "IN" };
        private Button _ackAlertsBtn;
        private Button _hdrAckAlertsBtn;

        // Tab 7: Local Network (LAN & Virtual Switches)
        private DataGrid _lanGrid;
        private TextBlock _lanSummaryText;
        private string _lastLanTabLabel = "Local Network (LAN)";

        // Tab 8: Ignored UI Noise Suppression (100% WFP + Audit Logging Active)
        private DataGrid _ignoredGrid;
        private TextBlock _ignoredSummaryText;
        private Button _ignoreScopeCycleBtn;
        private int _ignoreScopeIdx;
        private static readonly string[] IgnoreScopes = new string[] { "Auto", "Process+Target", "Domain", "IP:Port" };
        private string _lastIgnoredTabLabel = "Ignored";

        // Footer bar
        private TextBlock _footerLeftText;
        private TextBlock _footerRightText;

        private double _savedExpandedWidth = 1380;
        private double _savedExpandedHeight = 840;
        private double _savedExpandedLeft;
        private double _savedExpandedTop;
        private bool _hasSavedExpandedPosition;
        private bool _suppressSizeTracking;

        public MainWidgetWindow(string baseDir, bool startClosedInSystemTray)
            : this(baseDir, startClosedInSystemTray, false)
        {
        }

        public MainWidgetWindow(string baseDir, bool startHiddenInSystemTray, bool suppressOsTrayIcons)
        {
            _baseDir = baseDir;
            _isHiddenInTray = startHiddenInSystemTray;
            _isBannerMode = false;
            _suppressOsTrayIcons = suppressOsTrayIcons;

            Title = "WinSecurePC Firewall Widget";
            WindowStyle = WindowStyle.None;
            AllowsTransparency = false;
            Background = WidgetTheme.BrushWindowBg;
            Topmost = false;
            ShowInTaskbar = !startHiddenInSystemTray;

            string icoPath = System.IO.Path.Combine(_baseDir, "assets", "winsecurepc.ico");
            if (File.Exists(icoPath))
            {
                BitmapImage icoImg = LoadBitmapUnlocked(icoPath);
                if (icoImg != null) Icon = icoImg;
            }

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
            BuildUserInterface();
            InitSystemTray();
            ApplyWindowModeLayout(true, false);
            ApplySnapshotToUi();
            if (!_suppressOsTrayIcons)
            {
                RefreshUiFromBackend();
            }

            Loaded += delegate
            {
                if (!_isHiddenInTray && !_isBannerMode && !_isFullScreen)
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

            SizeChanged += delegate
            {
                if (!_suppressSizeTracking && !_isHiddenInTray && !_isBannerMode && !_isFullScreen && WindowState == WindowState.Normal)
                {
                    if (Width >= 860) _savedExpandedWidth = Width;
                    if (Height >= 520) _savedExpandedHeight = Height;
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
                    else if (!_isHiddenInTray && !_isFullScreen)
                    {
                        _savedExpandedLeft = Left;
                        _savedExpandedTop = Top;
                        _hasSavedExpandedPosition = true;
                    }
                }
            };

            Closing += OnWindowClosing;
        }

        private bool EnsureAdminAuthorizedInteractive(string actionDescription)
        {
            Window ownerWin = (!_isHiddenInTray && !_isBannerMode && IsVisible && WindowState != WindowState.Minimized) ? this : null;
            AdminPasswordDialog dlg = new AdminPasswordDialog(ownerWin, actionDescription, SendBackendCommand);
            bool? res = dlg.ShowDialog();
            if (res == true && !string.IsNullOrEmpty(dlg.IssuedTicket))
            {
                _adminSessionTicket = dlg.IssuedTicket;
                _adminTicketExpiresUtc = DateTime.UtcNow.AddSeconds(45);
                return true;
            }
            SetFooterNotice("Administrator privileges password/PIN required — view/log mode remains active.");
            return false;
        }

        private void SendMutatingCommandWithAdminPrompt(string actionDescription, IpcRequest req, Action<IpcResponse> onCompleted, Action onCancelled)
        {
            _adminSessionTicket = null;
            _adminTicketExpiresUtc = DateTime.MinValue;

            if (!EnsureAdminAuthorizedInteractive(actionDescription))
            {
                if (onCancelled != null) onCancelled();
                return;
            }

            string oneTimeTicket = _adminSessionTicket;
            _adminSessionTicket = null;
            _adminTicketExpiresUtc = DateTime.MinValue;

            req.AdminTicket = oneTimeTicket;
            SendBackendCommandAsync(req, delegate(IpcResponse r)
            {
                if (r != null && r.AuthRequired)
                {
                    if (EnsureAdminAuthorizedInteractive(actionDescription))
                    {
                        req.AdminTicket = _adminSessionTicket;
                        _adminSessionTicket = null;
                        _adminTicketExpiresUtc = DateTime.MinValue;
                        SendBackendCommandAsync(req, onCompleted);
                    }
                    else if (onCancelled != null)
                    {
                        onCancelled();
                    }
                    return;
                }
                if (onCompleted != null) onCompleted(r);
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
                lock (_backendSync)
                {
                    bool svcInstalled = IsWindowsServiceInstalledOrStarting();
                    int maxAttempts = svcInstalled ? 12 : 2;
                    for (int attempt = 0; attempt < maxAttempts; attempt++)
                    {
                        IpcResponse probe = LocalIpcClient.TrySend(new IpcRequest { Command = "GET_SNAPSHOT" }, 450);
                        if (probe != null && probe.Ok && probe.Snapshot != null)
                        {
                            _usingRemoteService = true;
                            initialSnap = probe.Snapshot;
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
                        initialSnap = _localEngine.GetSnapshot();
                    }
                }

                if (initialSnap != null)
                {
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (_uiTimer != null && _uiTimer.IsEnabled)
                        {
                            _lastSnapshot = initialSnap;
                            ApplySnapshotToUi();
                            if (!_initialAutoWidthApplied && !_isHiddenInTray && !_isBannerMode && !_isFullScreen)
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
            lock (_backendSync)
            {
                if (!_usingRemoteService && (DateTime.UtcNow - _lastServiceReconnectProbeUtc).TotalSeconds >= 4.0)
                {
                    _lastServiceReconnectProbeUtc = DateTime.UtcNow;
                    IpcResponse svcProbe = LocalIpcClient.TrySend(new IpcRequest { Command = "GET_SNAPSHOT" }, 250);
                    if (svcProbe != null && svcProbe.Ok && svcProbe.Snapshot != null)
                    {
                        _usingRemoteService = true;
                        if (_localEngine != null)
                        {
                            try { _localEngine.Dispose(); } catch { }
                            _localEngine = null;
                        }
                        if (req != null && req.Command == "GET_SNAPSHOT")
                        {
                            return svcProbe;
                        }
                    }
                }

                if (_usingRemoteService)
                {
                    IpcResponse r = LocalIpcClient.TrySend(req, 3500);
                    if (r != null) return r;

                    _usingRemoteService = false;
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

                return LocalIpcServer.ExecuteCommand(_localEngine, req, true, false);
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

        private static bool IsInsideInteractiveButton(DependencyObject source)
        {
            DependencyObject cur = source;
            while (cur != null)
            {
                if (cur is Button) return true;
                cur = VisualTreeHelper.GetParent(cur);
            }
            return false;
        }

        private void BuildUserInterface()
        {
            _outerBorder = new Border
            {
                Background = WidgetTheme.BrushWindowBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1.2),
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
                    return;
                }
                if (e.ClickCount >= 2)
                {
                    _bannerDragPending = false;
                    e.Handled = true;
                    ExpandToMainWindow();
                    return;
                }
                if (e.ClickCount == 1)
                {
                    _bannerDragPending = true;
                    try { _bannerDragStartScreenPt = PointToScreen(e.GetPosition(this)); } catch { _bannerDragPending = false; }
                }
            };
            root.MouseMove += delegate(object s, MouseEventArgs e)
            {
                if (!_bannerDragPending) return;
                if (e.LeftButton != MouseButtonState.Pressed)
                {
                    _bannerDragPending = false;
                    return;
                }
                try
                {
                    Point curPt = PointToScreen(e.GetPosition(this));
                    if (Math.Abs(curPt.X - _bannerDragStartScreenPt.X) >= 4.0 ||
                        Math.Abs(curPt.Y - _bannerDragStartScreenPt.Y) >= 4.0)
                    {
                        _bannerDragPending = false;
                        DragMove();
                    }
                }
                catch
                {
                    _bannerDragPending = false;
                }
            };
            root.MouseLeftButtonUp += delegate
            {
                _bannerDragPending = false;
            };

            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 0: Shield Logo
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 1: FW:
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 2: Active:
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 3: Out:
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 4: In:
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 5: X (send to System Tray only)

            _lastBannerShieldBrush = WidgetTheme.BrushEmerald;
            _bannerShieldHost = new ContentControl
            {
                Width = 20,
                Height = 20,
                Margin = new Thickness(0, 0, 10, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Content = TrayShieldIconRenderer.CreateVectorShieldGraphic(20, _lastBannerShieldBrush)
            };
            Grid.SetColumn(_bannerShieldHost, 0);
            root.Children.Add(_bannerShieldHost);

            _bannerFwVal = WidgetTheme.MakeSingleLineText("FW: Public", 11.5, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            _bannerFwVal.Margin = new Thickness(0, 0, 11, 0);
            Grid.SetColumn(_bannerFwVal, 1);
            root.Children.Add(_bannerFwVal);

            _bannerActiveVal = WidgetTheme.MakeSingleLineText("Active: 0", 11.5, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            _bannerActiveVal.Margin = new Thickness(0, 0, 11, 0);
            Grid.SetColumn(_bannerActiveVal, 2);
            root.Children.Add(_bannerActiveVal);

            _bannerOutBlockVal = WidgetTheme.MakeSingleLineText("Out: 0", 11.5, FontWeights.Bold, WidgetTheme.BrushCrimson, WidgetTheme.FontMono);
            _bannerOutBlockPill = new Border
            {
                Background = Brushes.Transparent,
                BorderBrush = Brushes.Transparent,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 1, 6, 1),
                Margin = new Thickness(0, 0, 7, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = _bannerOutBlockVal
            };
            Grid.SetColumn(_bannerOutBlockPill, 3);
            root.Children.Add(_bannerOutBlockPill);

            _bannerInBlockVal = WidgetTheme.MakeSingleLineText("In: 0", 11.5, FontWeights.Bold, WidgetTheme.BrushAmber, WidgetTheme.FontMono);
            _bannerInBlockPill = new Border
            {
                Background = Brushes.Transparent,
                BorderBrush = Brushes.Transparent,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 1, 6, 1),
                Margin = new Thickness(0, 0, 9, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = _bannerInBlockVal
            };
            Grid.SetColumn(_bannerInBlockPill, 4);
            root.Children.Add(_bannerInBlockPill);

            Button closeBannerBtn = WidgetTheme.MakeTacticalButton("X", WidgetTheme.BrushCrimson, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            closeBannerBtn.MinHeight = 24;
            closeBannerBtn.ToolTip = "Close to System Tray";
            closeBannerBtn.Click += delegate { HideToSystemTray(); };
            Grid.SetColumn(closeBannerBtn, 5);
            root.Children.Add(closeBannerBtn);

            return root;
        }

        private Grid BuildExpandedWidgetUi()
        {
            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 0: Header
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 1: Telemetry Cards
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 2: Nav Tabs + Quick Block + Filter
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // 3: Content
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 4: Footer

            // --- ROW 0: HEADER BAR ---
            Border headerBorder = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, 0, 1),
                CornerRadius = new CornerRadius(10, 10, 0, 0),
                Padding = new Thickness(10, 8, 10, 8),
                MinHeight = 44
            };
            headerBorder.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (e.ClickCount == 2)
                {
                    e.Handled = true;
                    ToggleFullScreenMode();
                    return;
                }
                OnDragSurfaceMouseDown(s, e);
            };

            Grid headerGrid = new Grid();
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _expShieldHost = new ContentControl
            {
                Width = 26,
                Height = 26,
                Margin = new Thickness(0, 0, 8, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Content = TrayShieldIconRenderer.CreateVectorShieldGraphic(26, WidgetTheme.BrushEmerald)
            };
            Grid.SetColumn(_expShieldHost, 0);
            headerGrid.Children.Add(_expShieldHost);

            StackPanel titleStack = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 6, 0) };
            titleStack.Children.Add(WidgetTheme.MakeSingleLineText("WINSECUREPC", 13.5, FontWeights.Bold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi));
            TextBlock subVer = WidgetTheme.MakeSingleLineText(" v" + AppConstants.Version, 10.5, FontWeights.SemiBold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            titleStack.Children.Add(subVer);
            Grid.SetColumn(titleStack, 1);
            headerGrid.Children.Add(titleStack);

            _expModeText = WidgetTheme.MakeSingleLineText("ENFORCING", 10.5, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            _expModeBadge = new Border
            {
                Background = WidgetTheme.BrushEmeraldDim,
                BorderBrush = WidgetTheme.BrushEmerald,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(7, 2, 7, 2),
                Margin = new Thickness(0, 0, 6, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = _expModeText
            };
            Grid.SetColumn(_expModeBadge, 2);
            headerGrid.Children.Add(_expModeBadge);

            Grid telemetryStrip = new Grid { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 6, 0) };
            telemetryStrip.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            telemetryStrip.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            telemetryStrip.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            Grid nicInner = new Grid { VerticalAlignment = VerticalAlignment.Center };
            nicInner.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            nicInner.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            TextBlock nicTag = WidgetTheme.MakeSingleLineText("NIC ", 9.5, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
            _expNicText = WidgetTheme.MakeSingleLineText("Detecting...", 10.8, FontWeights.SemiBold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontMono);
            Grid.SetColumn(nicTag, 0);
            Grid.SetColumn(_expNicText, 1);
            nicInner.Children.Add(nicTag);
            nicInner.Children.Add(_expNicText);
            _expNicPill = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(7, 3, 7, 3),
                Margin = new Thickness(0, 0, 5, 0),
                MaxWidth = 315,
                VerticalAlignment = VerticalAlignment.Center,
                Child = nicInner
            };
            Grid.SetColumn(_expNicPill, 0);
            telemetryStrip.Children.Add(_expNicPill);

            StackPanel speedInner = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _expRxSpeedText = WidgetTheme.MakeSingleLineText("↓ 0 B/s", 10.6, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            _expRxSpeedText.Margin = new Thickness(0, 0, 6, 0);
            _expTxSpeedText = WidgetTheme.MakeSingleLineText("↑ 0 B/s", 10.6, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            speedInner.Children.Add(_expRxSpeedText);
            speedInner.Children.Add(_expTxSpeedText);
            _expSpeedPill = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 3, 6, 3),
                Margin = new Thickness(0, 0, 4, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = speedInner
            };
            Grid.SetColumn(_expSpeedPill, 1);
            telemetryStrip.Children.Add(_expSpeedPill);

            Grid profInner = new Grid { VerticalAlignment = VerticalAlignment.Center };
            profInner.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            profInner.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            TextBlock profTag = WidgetTheme.MakeSingleLineText("FW ", 9.5, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
            _expProfileText = WidgetTheme.MakeSingleLineText("Public · ON", 10.8, FontWeights.SemiBold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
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
                Padding = new Thickness(7, 3, 7, 3),
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Center,
                Child = profInner
            };
            Grid.SetColumn(_expProfileBadge, 2);
            telemetryStrip.Children.Add(_expProfileBadge);

            Grid.SetColumn(telemetryStrip, 3);
            headerGrid.Children.Add(telemetryStrip);

            StackPanel headerActions = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            _hdrAckAlertsBtn = WidgetTheme.MakeTacticalButton("✓ Ack Alerts", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(9, 2, 9, 2));
            _hdrAckAlertsBtn.MinHeight = 23;
            _hdrAckAlertsBtn.Margin = new Thickness(0, 0, 7, 0);
            _hdrAckAlertsBtn.ToolTip = "Acknowledge unread blocked alerts across the console";
            _hdrAckAlertsBtn.Click += delegate { OnAckAlertsClicked(); };
            headerActions.Children.Add(_hdrAckAlertsBtn);

            Button minBtn = WidgetTheme.MakeTacticalButton("—", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            minBtn.MinHeight = 23;
            minBtn.Margin = new Thickness(0, 0, 4, 0);
            minBtn.ToolTip = "Minimize to Always-on-Top movable banner";
            minBtn.Click += delegate { MinimizeToAlwaysOnTopBanner(); };

            _expFullScreenBtn = WidgetTheme.MakeTacticalButton("□", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            _expFullScreenBtn.MinHeight = 23;
            _expFullScreenBtn.Margin = new Thickness(0, 0, 4, 0);
            _expFullScreenBtn.ToolTip = "Full Screen";
            _expFullScreenBtn.Click += delegate { ToggleFullScreenMode(); };

            Button closeBtn = WidgetTheme.MakeTacticalButton("X", WidgetTheme.BrushCrimson, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            closeBtn.MinHeight = 23;
            closeBtn.ToolTip = "Close window to System Tray";
            closeBtn.Click += delegate { HideToSystemTray(); };

            headerActions.Children.Add(minBtn);
            headerActions.Children.Add(_expFullScreenBtn);
            headerActions.Children.Add(closeBtn);
            Grid.SetColumn(headerActions, 4);
            headerGrid.Children.Add(headerActions);

            headerBorder.Child = headerGrid;
            Grid.SetRow(headerBorder, 0);
            root.Children.Add(headerBorder);

            // --- ROW 1: 6 PROPORTIONAL SECUREPC TELEMETRY CARDS ---
            Grid cardsGrid = new Grid { Margin = new Thickness(12, 7, 12, 5) };
            for (int c = 0; c < 6; c++)
            {
                cardsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            }

            Border cardAllowed = MakeMetricCard(0, "ALLOWED ACTIVE", "0", "0 tracked", WidgetTheme.BrushEmerald, 15.8, out _cardAllowedVal, out _cardAllowedSub, new Thickness(0, 0, 5, 0));
            WireKpiCardDrillDown(cardAllowed, WidgetTheme.BrushEmerald, "Click to drill down into Live Connections (resets active filter)", delegate
            {
                DrillDownFromKpiCard(0, "ALL");
            });
            cardsGrid.Children.Add(cardAllowed);

            Border cardOutBlocks = MakeMetricCard(1, "OUTBOUND BLOCKS", "0", "Local blocks", WidgetTheme.BrushCrimson, 15.8, out _cardOutBlockVal, out _cardOutBlockSub, new Thickness(0, 0, 5, 0));
            WireKpiCardDrillDown(cardOutBlocks, WidgetTheme.BrushCrimson, "Click to drill down into Outbound Blocked Events (resets conflicting filters)", delegate
            {
                DrillDownFromKpiCard(1, "OUT");
            });
            cardsGrid.Children.Add(cardOutBlocks);

            Border cardInBlocks = MakeMetricCard(2, "INBOUND BLOCKS", "0", "Perimeter drops", WidgetTheme.BrushAmber, 15.8, out _cardInBlockVal, out _cardInBlockSub, new Thickness(0, 0, 5, 0));
            WireKpiCardDrillDown(cardInBlocks, WidgetTheme.BrushAmber, "Click to drill down into Inbound Blocked Events (resets conflicting filters)", delegate
            {
                DrillDownFromKpiCard(1, "IN");
            });
            cardsGrid.Children.Add(cardInBlocks);

            Border cardPrimaryGeo = MakeMetricCard(3, "CN / RU / IR", "0·0·0", "CN/HK · RU/BY · IR", WidgetTheme.BrushTextPrimary, 14.5, out _cardPrimaryGeoVal, out _cardPrimaryGeoSub, new Thickness(0, 0, 5, 0));
            WireKpiCardDrillDown(cardPrimaryGeo, WidgetTheme.BrushCyan, "Click to open Region & FVEY Policy controls", delegate
            {
                DrillDownFromKpiCard(3, "ALL");
            });
            cardsGrid.Children.Add(cardPrimaryGeo);

            Border cardRegionalGeo = MakeMetricCard(4, "ME / APAC / TLD", "0·0·0", "Non-FVEY + Domain", WidgetTheme.BrushCyan, 14.5, out _cardRegionalGeoVal, out _cardRegionalGeoSub, new Thickness(0, 0, 5, 0));
            WireKpiCardDrillDown(cardRegionalGeo, WidgetTheme.BrushCyan, "Click to open Region & FVEY Policy & Disallowed TLD controls", delegate
            {
                DrillDownFromKpiCard(3, "ALL");
            });
            cardsGrid.Children.Add(cardRegionalGeo);

            Border sparkCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(9, 5, 9, 5),
                MinHeight = 56
            };
            Grid sparkLayout = new Grid();
            sparkLayout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            sparkLayout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            TextBlock sparkHdr = WidgetTheme.MakeSingleLineText("LIVE ACTIVITY (60S)", 9.6, FontWeights.Bold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            Grid.SetRow(sparkHdr, 0);
            sparkLayout.Children.Add(sparkHdr);

            _expSparkCanvas = new Canvas { MinHeight = 26, ClipToBounds = true, Margin = new Thickness(0, 3, 0, 0) };
            _expAllowLine = new Polyline { Stroke = WidgetTheme.BrushCyan, StrokeThickness = 1.7 };
            _expBlockLine = new Polyline { Stroke = WidgetTheme.BrushCrimson, StrokeThickness = 1.9 };
            _expSparkCanvas.Children.Add(_expAllowLine);
            _expSparkCanvas.Children.Add(_expBlockLine);
            _expSparkCanvas.SizeChanged += delegate { RedrawAllSparklines(); };
            Grid.SetRow(_expSparkCanvas, 1);
            sparkLayout.Children.Add(_expSparkCanvas);
            sparkCard.Child = sparkLayout;
            Grid.SetColumn(sparkCard, 5);
            cardsGrid.Children.Add(sparkCard);

            Grid.SetRow(cardsGrid, 1);
            root.Children.Add(cardsGrid);

            // --- ROW 2: UNIFIED SINGLE-ROW FOLDER TAB STRIP (SecurePC v2.4.3 sleek obsidian deck parity) ---
            Grid navRow = new Grid { Margin = new Thickness(12, 2, 12, 0) };
            Panel.SetZIndex(navRow, 20);

            ScrollViewer tabScroll = new ScrollViewer
            {
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                VerticalScrollBarVisibility = ScrollBarVisibility.Disabled
            };

            StackPanel tabStrip = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Bottom };
            string[] tabTitles = new string[]
            {
                "Live Connections",     // 0
                "Blocked",              // 1
                "Logging & Scanner",    // 2
                "Region & FVEY Policy", // 3
                "Allowlist & System",   // 4
                "Traffic Analysis",     // 5 (renamed from Forensics)
                "About",                // 6
                "Local Network (LAN)",  // 7
                "Ignored",              // 8
                "Access Logging",       // 9
                "Settings"              // 10
            };
            _tabButtons = new Button[tabTitles.Length];

            // Primary Telemetry & Rule Tables Group (mounted flush on unified deck frame)
            int[] leftTabOrder = new int[] { 0, 7, 1, 4, 8, 2 };
            for (int di = 0; di < leftTabOrder.Length; di++)
            {
                int capturedIdx = leftTabOrder[di];
                Button deckTb = WidgetTheme.MakeCardDeckTabButton(tabTitles[capturedIdx], WidgetTheme.BrushTextSecondary, WidgetTheme.BrushHeaderBg, WidgetTheme.BrushBorder, new Thickness(9, 4, 9, 4));
                deckTb.Click += delegate { SelectTab(capturedIdx); };
                _tabButtons[capturedIdx] = deckTb;
                tabStrip.Children.Add(deckTb);
            }

            // Clean vertical separator between Telemetry Tables and Policy / Traffic Analysis / Access / Settings / About
            Border tabSep = new Border
            {
                Width = 1,
                Height = 16,
                Background = WidgetTheme.BrushBorderBright,
                Margin = new Thickness(5, 0, 7, 5),
                VerticalAlignment = VerticalAlignment.Bottom
            };
            tabStrip.Children.Add(tabSep);

            int[] rightTabOrder = new int[] { 3, 5, 9, 10, 6 };
            for (int pi = 0; pi < rightTabOrder.Length; pi++)
            {
                int capturedIdx = rightTabOrder[pi];
                Button deckTb = WidgetTheme.MakeCardDeckTabButton(tabTitles[capturedIdx], WidgetTheme.BrushTextSecondary, WidgetTheme.BrushHeaderBg, WidgetTheme.BrushBorder, new Thickness(9, 4, 9, 4));
                deckTb.Click += delegate { SelectTab(capturedIdx); };
                _tabButtons[capturedIdx] = deckTb;
                tabStrip.Children.Add(deckTb);
            }
            tabScroll.Content = tabStrip;
            navRow.Children.Add(tabScroll);

            Grid.SetRow(navRow, 2);
            root.Children.Add(navRow);

            // --- ROW 3: UNIFIED OBSIDIAN DECK FRAME (Tactical Sub-Toolbar + Active Page Workspace) ---
            Grid contentHost = new Grid { Margin = new Thickness(12, 0, 12, 8) };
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
                BuildAccessLoggingPanel(),
                BuildSettingsPanel()
            };

            Grid deckMasterGrid = new Grid();
            deckMasterGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            deckMasterGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            _tacticalSubToolbar = BuildTacticalSubToolbar();
            Grid.SetRow(_tacticalSubToolbar, 0);
            deckMasterGrid.Children.Add(_tacticalSubToolbar);

            Grid pagesStage = new Grid();
            for (int i = 0; i < _tabPanels.Length; i++)
            {
                pagesStage.Children.Add(_tabPanels[i]);
            }
            Grid.SetRow(pagesStage, 1);
            deckMasterGrid.Children.Add(pagesStage);

            _cardDeckHost = new Grid();
            _cardDeckFrontBorder = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushEmerald,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(0, 7, 7, 7),
                Padding = new Thickness(8, 7, 8, 7),
                Child = deckMasterGrid
            };
            _cardDeckHost.Children.Add(_cardDeckFrontBorder);
            contentHost.Children.Add(_cardDeckHost);

            Grid.SetRow(contentHost, 3);
            root.Children.Add(contentHost);

            // --- ROW 4: STATUS FOOTER BAR ---
            Border footer = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 1, 0, 0),
                CornerRadius = new CornerRadius(0, 0, 10, 10),
                Padding = new Thickness(14, 6, 14, 6),
                MinHeight = 28
            };
            Grid footerGrid = new Grid();
            footerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            footerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _footerLeftText = WidgetTheme.MakeSingleLineText("Initializing WFP & Offline GeoIP Engine...", 11.2, FontWeights.Normal, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            Grid.SetColumn(_footerLeftText, 0);
            footerGrid.Children.Add(_footerLeftText);

            _footerRightText = WidgetTheme.MakeSingleLineText("Offline GeoIP DB Ready", 11.2, FontWeights.SemiBold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            _footerRightText.Margin = new Thickness(12, 0, 0, 0);
            Grid.SetColumn(_footerRightText, 1);
            footerGrid.Children.Add(_footerRightText);

            footer.Child = footerGrid;
            Grid.SetRow(footer, 4);
            root.Children.Add(footer);

            SelectTab(0);
            return root;
        }

        private void RegisterSortableAutoGrid(DataGrid grid)
        {
            WidgetTheme.StyleDarkDataGrid(grid);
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
                int insertAt = Math.Min(i, _liveRows.Count);
                _liveRows.Insert(insertAt, c);
            }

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
                        _blockedRows[i].ShowAllowButton != nextList[i].ShowAllowButton ||
                        _blockedRows[i].Action != nextList[i].Action)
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
                    _blockedRows.Add(nextList[i]);
                }
            }
            ApplySavedSortDescription(_blockedGrid);
            StabilizeGridColumnHighWaterWidths(_blockedGrid);
        }

        private Border BuildTacticalSubToolbar()
        {
            Border bar = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(8, 4, 8, 4),
                Margin = new Thickness(0, 0, 0, 6)
            };

            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            // Left: Quick Block input + Block button
            Border quickBlockBorder = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(7, 1.5, 4, 1.5),
                Margin = new Thickness(0, 0, 8, 0),
                MinHeight = 25,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid qbGrid = new Grid();
            qbGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            qbGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(175) });
            qbGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock qbLbl = WidgetTheme.MakeSingleLineText("Quick Block: ", 10.6, FontWeights.Bold, WidgetTheme.BrushCrimson, WidgetTheme.FontUi);
            qbLbl.Cursor = Cursors.Hand;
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
                FontSize = 11.2,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = "Enter single IP (203.0.113.5), CIDR (203.0.113.0/24), IP range (203.0.113.1-203.0.113.99), or Domain (example.org)"
            };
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

            Button qbBtn = WidgetTheme.MakeTacticalButton("Block", WidgetTheme.BrushCrimson, WidgetTheme.BrushCrimsonDim, WidgetTheme.BrushCrimson, new Thickness(9, 1.5, 9, 1.5));
            qbBtn.MinHeight = 21;
            qbBtn.Margin = new Thickness(4, 0, 0, 0);
            qbBtn.Click += delegate { OnQuickBlockClicked(); };
            Grid.SetColumn(qbBtn, 2);
            qbGrid.Children.Add(qbBtn);
            quickBlockBorder.Child = qbGrid;
            Grid.SetColumn(quickBlockBorder, 0);
            g.Children.Add(quickBlockBorder);

            // Center: Live Filter box
            Border searchBorder = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(7, 2, 7, 2),
                Margin = new Thickness(0, 0, 8, 0),
                MinHeight = 25,
                MaxWidth = 420,
                HorizontalAlignment = HorizontalAlignment.Stretch,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid searchGrid = new Grid();
            searchGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            searchGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            TextBlock searchLbl = WidgetTheme.MakeSingleLineText("Filter: ", 10.6, FontWeights.SemiBold, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            Grid.SetColumn(searchLbl, 0);
            searchGrid.Children.Add(searchLbl);

            _searchBox = new TextBox
            {
                Background = Brushes.Transparent,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(0),
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.4,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = "Instant live substring filter across active table rows"
            };
            _searchBox.TextChanged += delegate { ApplyGridsFromSnapshot(true); };
            Grid.SetColumn(_searchBox, 1);
            searchGrid.Children.Add(_searchBox);
            searchBorder.Child = searchGrid;
            Grid.SetColumn(searchBorder, 1);
            g.Children.Add(searchBorder);

            // Right: Blue Team Quick Triage Actions (Analyze Selected · Reset Columns · Pause Table)
            StackPanel rightBar = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };

            Button analyzeBtn = WidgetTheme.MakeTacticalButton("Analyze Selected", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(9, 2, 9, 2));
            analyzeBtn.MinHeight = 23;
            analyzeBtn.Margin = new Thickness(0, 0, 6, 0);
            analyzeBtn.ToolTip = "Open full Traffic Analysis forensic breakdown of the process, service, registry keys & binary for the selected row (or right-click any row)";
            analyzeBtn.Click += delegate { AnalyzeSelectedRowFromActiveTab(); };
            rightBar.Children.Add(analyzeBtn);

            Button resetColsBtn = WidgetTheme.MakeTacticalButton("Reset Columns", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            resetColsBtn.MinHeight = 23;
            resetColsBtn.Margin = new Thickness(0, 0, 8, 0);
            resetColsBtn.ToolTip = "Snap active table column widths cleanly back to auto-fit defaults";
            resetColsBtn.Click += delegate { ResetActiveGridColumns(); };
            rightBar.Children.Add(resetColsBtn);

            _chkPauseTables = WidgetTheme.MakeColoredCheckBox(
                "Pause Table",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushTextSecondary);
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
            rightBar.Children.Add(_chkPauseTables);

            Grid.SetColumn(rightBar, 2);
            g.Children.Add(rightBar);
            bar.Child = g;
            return bar;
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
            else if (_activeTabIndex == 9 && _accessWorkspace != null)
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
            if (_isHiddenInTray || _isBannerMode || _isFullScreen) return;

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
                    double aw = activeGrid.Columns[i].ActualWidth;
                    if (aw <= 1) aw = activeGrid.Columns[i].MinWidth;
                    activeSum += aw;
                }
                if (activeSum > maxSumCols) maxSumCols = activeSum;
            }

            Rect work = GetCurrentMonitorWorkArea();
            // Account for outer margins (12+12), DataGrid border + vertical scrollbar reserve (~42)
            double desiredWidth = maxSumCols + 68.0;
            double minW = Math.Min(1040.0, work.Width - 16.0);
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

        private DataGrid GetActiveTabDataGrid()
        {
            if (_activeTabIndex == 0) return _liveGrid;
            if (_activeTabIndex == 1) return _blockedGrid;
            if (_activeTabIndex == 2) return _loggingGrid;
            if (_activeTabIndex == 3) return _countryGrid;
            if (_activeTabIndex == 4) return _allowGrid;
            if (_activeTabIndex == 5) return _forensicsWorkspace != null ? _forensicsWorkspace.PrimaryGrid : null;
            if (_activeTabIndex == 7) return _lanGrid;
            if (_activeTabIndex == 8) return _ignoredGrid;
            if (_activeTabIndex == 9) return _accessWorkspace != null ? _accessWorkspace.PrimaryGrid : null;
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
            card.MouseLeftButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
                if (onClick != null) onClick();
            };
        }

        public void DrillDownFromKpiCard(int targetTab, string blockedDirFilter)
        {
            // Clear stale search filter so drill-down never opens an unexpectedly empty tab
            if (_searchBox != null && !string.IsNullOrEmpty(_searchBox.Text))
            {
                _searchBox.Text = "";
            }

            if (targetTab == 1)
            {
                // Ensure historical acked events are visible on KPI drill-down and set requested direction filter
                _showAckedBlockedHistory = true;
                if (_chkShowAckedHistory != null)
                {
                    _suppressCheckEvents = true;
                    _chkShowAckedHistory.IsChecked = true;
                    _suppressCheckEvents = false;
                }
                for (int i = 0; i < BlockedDirFilters.Length; i++)
                {
                    if (string.Equals(BlockedDirFilters[i], blockedDirFilter ?? "ALL", StringComparison.OrdinalIgnoreCase))
                    {
                        _blockedDirIdx = i;
                        break;
                    }
                }
                if (_blockedDirCycleBtn != null)
                {
                    RebuildSelectorLabel(_blockedDirCycleBtn, "Dir: " + BlockedDirFilters[_blockedDirIdx]);
                }
            }

            SelectTab(targetTab);
            if (targetTab == 0)
            {
                SetFooterNotice("KPI Drill-Down: showing active allowed connections (cleared conflicting filters).");
            }
            else if (targetTab == 1)
            {
                SetFooterNotice(string.Format("KPI Drill-Down: showing {0} blocked firewall events.",
                    blockedDirFilter == "OUT" ? "Outbound (OUT)" : (blockedDirFilter == "IN" ? "Inbound (IN)" : "All")));
            }
            else if (targetTab == 3)
            {
                SetFooterNotice("KPI Drill-Down: showing Region, FVEY & Disallowed TLD policy matrix.");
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
            colText.SetValue(ColumnDefinition.WidthProperty, GridLength.Auto);
            gridFactory.AppendChild(colText);

            FrameworkElementFactory colBtn = new FrameworkElementFactory(typeof(ColumnDefinition));
            colBtn.SetValue(ColumnDefinition.WidthProperty, GridLength.Auto);
            gridFactory.AppendChild(colBtn);

            FrameworkElementFactory domainTxt = new FrameworkElementFactory(typeof(TextBlock));
            domainTxt.SetBinding(TextBlock.TextProperty, new Binding("DomainDisplay"));
            domainTxt.SetBinding(FrameworkElement.ToolTipProperty, new Binding("TlsCertDetail"));
            domainTxt.SetValue(TextBlock.FontFamilyProperty, WidgetTheme.FontMono);
            domainTxt.SetValue(TextBlock.FontSizeProperty, 11.3);
            domainTxt.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            domainTxt.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);
            domainTxt.SetValue(FrameworkElement.MaxWidthProperty, 310.0);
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
            hover.Setters.Add(new Setter(Border.BorderBrushProperty, Brushes.White, "CertBd"));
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
                SortMemberPath = "FirewallProfile",
                CanUserSort = true,
                Width = DataGridLength.Auto,
                MinWidth = 64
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
            hover.Setters.Add(new Setter(Border.BorderBrushProperty, Brushes.White, "FwBd"));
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
            string exePath = System.Reflection.Assembly.GetExecutingAssembly().Location;
            string safeDom = (domain ?? "").Replace("\"", "");
            string safeProc = (procDisplay ?? "").Replace("\"", "");
            string args = string.IsNullOrEmpty(remoteIp)
                ? ("--apply-fw-rule " + mode)
                : string.Format("--apply-fw-rule {0} \"{1}\" \"{2}\" \"{3}\"", mode, remoteIp, safeDom, safeProc);

            System.Threading.ThreadPool.QueueUserWorkItem(delegate
            {
                bool ok = false;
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
                            p.WaitForExit(20000);
                            ok = (p.HasExited && p.ExitCode == 0);
                        }
                    }
                }
                catch
                {
                    ok = false;
                }

                Dispatcher.BeginInvoke(new Action(delegate
                {
                    RefreshUiFromBackend();
                    if (_activeTabIndex == 2) ExecuteLogScan();
                    if (ok)
                    {
                        SetFooterNotice(string.IsNullOrEmpty(remoteIp)
                            ? "Synchronized rules with Windows Defender Firewall."
                            : string.Format("Windows Defender Firewall {0} rule active for {1}.", mode.ToUpperInvariant(), remoteIp));
                    }
                    else
                    {
                        SetFooterNotice("Policy saved in WinSecurePC.");
                    }
                }));
            });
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

        // --- TAB 0: LIVE CONNECTIONS ---
        private Grid BuildLiveConnectionsPanel()
        {
            Grid panel = new Grid();
            panel.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            _liveGrid = new DataGrid();
            RegisterSortableAutoGrid(_liveGrid);
            _liveGrid.Columns.Add(WidgetTheme.MakeAutoCol("Time", "TimestampLocal", true, 68, 120));
            _liveGrid.Columns.Add(WidgetTheme.MakeAutoCol("Dir", "Direction", true, 46, 80));
            _liveGrid.Columns.Add(WidgetTheme.MakeAutoCol("Process", "ProcessDisplay", false, 95, 260));
            _liveGrid.Columns.Add(WidgetTheme.MakeAutoCol("Sig", "SignatureBadge", false, 58, 110));
            _liveGrid.Columns.Add(WidgetTheme.MakeAutoCol("SRC", "SourceEndpoint", true, 122, 240));
            _liveGrid.Columns.Add(WidgetTheme.MakeAutoCol("DST", "DestinationEndpoint", true, 122, 240));
            _liveGrid.Columns.Add(BuildDomainWithCertColumn(OpenCertificateInspector));
            _liveGrid.Columns.Add(BuildCertStatusColumn("TlsCertDetail"));
            _liveGrid.Columns.Add(WidgetTheme.MakeAutoCol("CC", "CountryCode", true, 44, 70));
            _liveGrid.Columns.Add(WidgetTheme.MakeAutoCol("Zone", "RegionBadge", true, 58, 110));
            _liveGrid.Columns.Add(BuildProfileColumn());
            _liveGrid.Columns.Add(BuildFirewallActionColumn("Verdict", HandleConnectionFirewallToggle, null, HandleIgnoreRowClicked));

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
            _liveGrid.MouseDoubleClick += delegate
            {
                ConnectionRecord sel = _liveGrid.SelectedItem as ConnectionRecord;
                if (sel != null && sel.CanViewCert)
                {
                    OpenCertificateInspector(sel);
                }
                else if (sel != null)
                {
                    InvestigateProcessAndOpenForensics(sel.ProcessId, sel.ProcessDisplay, sel.ProcessPath);
                }
            };
            AttachLiveGridContextMenu(_liveGrid);

            _liveGrid.ItemsSource = _liveRows;
            Grid.SetRow(_liveGrid, 0);
            panel.Children.Add(_liveGrid);

            StackPanel actionRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 6, 0, 0) };

            Button investigateBtn = WidgetTheme.MakeTacticalButton("Analyze Process (Traffic Analysis)", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 3, 10, 3));
            investigateBtn.Margin = new Thickness(0, 0, 7, 0);
            investigateBtn.ToolTip = "Run full read-only Traffic Analysis forensic breakdown on the selected process (PPID, PID, Service, Registry, Binary & Web/Endpoint Flow Graph)";
            investigateBtn.Click += delegate
            {
                ConnectionRecord sel = _liveGrid.SelectedItem as ConnectionRecord;
                if (sel == null && _liveGrid.Items.Count > 0)
                {
                    sel = _liveGrid.Items[0] as ConnectionRecord;
                    if (sel != null) _liveGrid.SelectedIndex = 0;
                }
                if (sel == null)
                {
                    SelectTab(5);
                    SetFooterNotice("Select a connection row or choose a process on the Traffic Analysis page.");
                    return;
                }
                InvestigateProcessAndOpenForensics(sel.ProcessId, sel.ProcessDisplay, sel.ProcessPath);
            };

            Button copyBtn = WidgetTheme.MakeTacticalButton("Copy Flow & Cert", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 4, 10, 4));
            copyBtn.Margin = new Thickness(0, 0, 8, 0);
            copyBtn.Click += delegate
            {
                ConnectionRecord sel = _liveGrid.SelectedItem as ConnectionRecord;
                if (sel != null)
                {
                    Clipboard.SetText(string.Format("{0} ({1}) | NIC {2} [{3}] | SRC {4} -> DST {5} | {6} [{7}] | Cert: {8}",
                        sel.ProcessDisplay, sel.ProcessId, sel.InterfaceName, sel.FirewallProfile, sel.SourceEndpoint, sel.DestinationEndpoint, sel.Domain, sel.CountryCode, sel.TlsCertBadge));
                    SetFooterNotice("Copied NIC/Profile, SRC/DST flow, and TLS certificate status to clipboard.");
                }
            };

            Button ignoreLiveBtn = WidgetTheme.MakeTacticalButton("Ignore Selected Noise", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 4, 10, 4));
            ignoreLiveBtn.ToolTip = "Mute selected repetitive process/domain/IP from Live/Blocked views while keeping 100% of Kernel WFP enforcement & disk audit logging active";
            ignoreLiveBtn.Click += delegate
            {
                ConnectionRecord sel = _liveGrid.SelectedItem as ConnectionRecord;
                if (sel == null)
                {
                    SetFooterNotice("Select a connection row first (or click inline Ignore on any row).");
                    return;
                }
                HandleIgnoreRowClicked(sel);
            };

            actionRow.Children.Add(investigateBtn);
            actionRow.Children.Add(copyBtn);
            actionRow.Children.Add(ignoreLiveBtn);
            Grid.SetRow(actionRow, 1);
            panel.Children.Add(actionRow);

            return panel;
        }

        // --- TAB 1: BLOCKED ("Unblock Process 15m" removed; "Pause Block 15m" added right of "Allow") ---
        private Grid BuildBlockedEventsPanel()
        {
            Grid panel = new Grid();
            panel.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            _blockedGrid = new DataGrid();
            RegisterSortableAutoGrid(_blockedGrid);
            _blockedGrid.Columns.Add(WidgetTheme.MakeAutoCol("Time", "TimestampLocal", true, 68, 120));
            _blockedGrid.Columns.Add(WidgetTheme.MakeAutoCol("Dir", "Direction", true, 46, 80));
            _blockedGrid.Columns.Add(WidgetTheme.MakeAutoCol("Process", "ProcessDisplay", false, 95, 240));
            _blockedGrid.Columns.Add(WidgetTheme.MakeAutoCol("Sig", "SignatureBadge", false, 58, 110));
            _blockedGrid.Columns.Add(WidgetTheme.MakeAutoCol("SRC", "SourceEndpoint", true, 122, 230));
            _blockedGrid.Columns.Add(WidgetTheme.MakeAutoCol("DST", "DestinationEndpoint", true, 122, 230));
            _blockedGrid.Columns.Add(WidgetTheme.MakeAutoCol("Domain", "Domain", true, 110, 280));
            _blockedGrid.Columns.Add(BuildCertStatusColumn("TlsCertBadge"));
            _blockedGrid.Columns.Add(WidgetTheme.MakeAutoCol("CC", "CountryCode", true, 44, 70));
            _blockedGrid.Columns.Add(BuildProfileColumn());
            _blockedGrid.Columns.Add(WidgetTheme.MakeAutoCol("Rule / Reason", "Reason", false, 140, 340));
            _blockedGrid.Columns.Add(BuildFirewallActionColumn("Action", HandleConnectionFirewallToggle, HandlePauseBlocked15Minutes, HandleIgnoreRowClicked));

            _blockedGrid.MouseDoubleClick += delegate
            {
                FirewallEventRecord sel = _blockedGrid.SelectedItem as FirewallEventRecord;
                if (sel != null)
                {
                    InvestigateProcessAndOpenForensics(sel.ProcessId, sel.ProcessDisplay, sel.ProcessPath);
                }
            };
            AttachBlockedGridContextMenu(_blockedGrid);

            _blockedGrid.ItemsSource = _blockedRows;
            Grid.SetRow(_blockedGrid, 0);
            panel.Children.Add(_blockedGrid);

            Grid actionRow = new Grid { Margin = new Thickness(0, 6, 0, 0) };
            actionRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            actionRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel leftBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            Button analyzeBlkBtn = WidgetTheme.MakeTacticalButton("Analyze Process", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 3, 10, 3));
            analyzeBlkBtn.Margin = new Thickness(0, 0, 7, 0);
            analyzeBlkBtn.ToolTip = "Open full Traffic Analysis forensic breakdown for the blocked process";
            analyzeBlkBtn.Click += delegate
            {
                FirewallEventRecord sel = _blockedGrid.SelectedItem as FirewallEventRecord;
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
                FirewallEventRecord sel = _blockedGrid.SelectedItem as FirewallEventRecord;
                if (sel == null)
                {
                    SetFooterNotice("Select a blocked event row first (or click inline Ignore on any row).");
                    return;
                }
                HandleIgnoreRowClicked(sel);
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
            rightControls.Children.Add(_ackAlertsBtn);
            Grid.SetColumn(rightControls, 1);
            actionRow.Children.Add(rightControls);

            Grid.SetRow(actionRow, 1);
            panel.Children.Add(actionRow);

            return panel;
        }

        // --- TAB 7: LOCAL NETWORK (LAN & VIRTUAL SWITCHES) ---
        private Grid BuildLocalLanPanel()
        {
            Grid panel = new Grid();
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            panel.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Border hdrCard = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 0, 0, 7)
            };
            _lanSummaryText = WidgetTheme.MakeSingleLineText(
                "Local Network (LAN) & Virtual Switches — Merging live RFC1918 / RDP (TCP+UDP 3389) sessions & reachable ARP peers (Physical LAN vs CONTAINER / VM isolated)",
                11.2, FontWeights.SemiBold, WidgetTheme.BrushEmerald, WidgetTheme.FontUi);
            hdrCard.Child = _lanSummaryText;
            Grid.SetRow(hdrCard, 0);
            panel.Children.Add(hdrCard);

            _lanGrid = new DataGrid();
            RegisterSortableAutoGrid(_lanGrid);
            _lanGrid.Columns.Add(WidgetTheme.MakeAutoCol("Peer IP", "PeerIp", true, 122, 220));
            _lanGrid.Columns.Add(WidgetTheme.MakeAutoCol("Scope", "ScopeBadge", true, 118, 175));
            _lanGrid.Columns.Add(WidgetTheme.MakeAutoCol("State", "NeighborState", true, 115, 175));
            _lanGrid.Columns.Add(WidgetTheme.MakeAutoCol("Dir", "Direction", true, 48, 80));
            _lanGrid.Columns.Add(WidgetTheme.MakeAutoCol("Active Services / Discovery", "ActiveServices", false, 180, 360));
            _lanGrid.Columns.Add(WidgetTheme.MakeAutoCol("Process", "ProcessSummary", false, 130, 280));
            _lanGrid.Columns.Add(WidgetTheme.MakeAutoCol("Interface", "InterfaceName", false, 120, 240));
            _lanGrid.Columns.Add(WidgetTheme.MakeAutoCol("Profile", "FirewallProfile", true, 72, 120));
            _lanGrid.Columns.Add(WidgetTheme.MakeAutoCol("MAC Address", "MacAddress", true, 135, 190));
            _lanGrid.MouseDoubleClick += delegate
            {
                LanPeerRecord p = _lanGrid.SelectedItem as LanPeerRecord;
                if (p != null) InvestigateLanPeerProcess(p);
            };
            AttachLanGridContextMenu(_lanGrid);
            Grid.SetRow(_lanGrid, 1);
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

                ContextMenu cm = WidgetTheme.MakeBlueTeamContextMenu();
                string procLbl = !string.IsNullOrEmpty(c.ProcessDisplay)
                    ? (" [" + c.ProcessDisplay + (c.ProcessId > 0 ? (" PID " + c.ProcessId) : "") + "]")
                    : "";
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "Analyze Process, Service, Registry & Binary (Traffic Analysis)" + procLbl,
                    WidgetTheme.BrushEmerald,
                    true,
                    delegate { InvestigateProcessAndOpenForensics(c.ProcessId, c.ProcessDisplay, c.ProcessPath); }));

                if (c.CanViewCert)
                {
                    cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                        "Inspect TLS X.509 Certificate (" + (c.DomainDisplay ?? c.RemoteIp) + ")",
                        WidgetTheme.BrushCyan,
                        true,
                        delegate { OpenCertificateInspector(c); }));
                }

                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Remote IP (" + (c.RemoteIp ?? "—") + ")", WidgetTheme.BrushTextPrimary, !string.IsNullOrEmpty(c.RemoteIp), delegate
                {
                    Clipboard.SetText(c.RemoteIp ?? "");
                    SetFooterNotice("Copied Remote IP -> " + c.RemoteIp);
                }));
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Full Flow & TLS Forensic Summary", WidgetTheme.BrushTextSecondary, true, delegate
                {
                    Clipboard.SetText(string.Format("{0} ({1}) | {2} | SRC {3} -> DST {4} | {5} [{6}] | Cert: {7}",
                        c.ProcessDisplay, c.ProcessId, c.ProcessPath ?? "—", c.SourceEndpoint, c.DestinationEndpoint, c.Domain, c.CountryCode, c.TlsCertBadge));
                    SetFooterNotice("Copied full connection forensic summary to clipboard.");
                }));

                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                if (c.ShowBlockButton)
                {
                    cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Block Endpoint Now (" + (c.RemoteIp ?? "IP") + ")", WidgetTheme.BrushCrimsonBright, true, delegate
                    {
                        HandleConnectionFirewallToggle(c, true);
                    }));
                }
                else if (c.ShowAllowButton)
                {
                    cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Allow Endpoint Now (" + (c.RemoteIp ?? "IP") + ")", WidgetTheme.BrushEmerald, true, delegate
                    {
                        HandleConnectionFirewallToggle(c, false);
                    }));
                }
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Quick Block IP / CIDR / Domain...", WidgetTheme.BrushCrimson, !string.IsNullOrEmpty(c.RemoteIp), delegate
                {
                    OpenQuickBlockWindow(c.RemoteIp ?? "");
                }));
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Ignore Repetitive UI Noise (Keep WFP & Audit Logs)", WidgetTheme.BrushAmberBright, true, delegate
                {
                    HandleIgnoreRowClicked(c);
                }));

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

                ContextMenu cm = WidgetTheme.MakeBlueTeamContextMenu();
                string procLbl = !string.IsNullOrEmpty(b.ProcessDisplay)
                    ? (" [" + b.ProcessDisplay + (b.ProcessId > 0 ? (" PID " + b.ProcessId) : "") + "]")
                    : "";
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "Analyze Process, Service, Registry & Binary (Traffic Analysis)" + procLbl,
                    WidgetTheme.BrushEmerald,
                    true,
                    delegate { InvestigateProcessAndOpenForensics(b.ProcessId, b.ProcessDisplay, b.ProcessPath); }));

                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Blocked Remote IP (" + (b.RemoteIp ?? "—") + ")", WidgetTheme.BrushCyan, !string.IsNullOrEmpty(b.RemoteIp), delegate
                {
                    Clipboard.SetText(b.RemoteIp ?? "");
                    SetFooterNotice("Copied Blocked IP -> " + b.RemoteIp);
                }));
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Full Blocked Event Forensic Record", WidgetTheme.BrushTextSecondary, true, delegate
                {
                    Clipboard.SetText(string.Format("{0} | {1} | {2} (PID {3}) | SRC {4} -> DST {5} | Domain: {6} [{7}] | Reason: {8}",
                        b.TimestampLocal, b.Direction, b.ProcessDisplay, b.ProcessId, b.SourceEndpoint, b.DestinationEndpoint, b.Domain, b.CountryCode, b.Reason));
                    SetFooterNotice("Copied blocked event forensic record to clipboard.");
                }));

                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Pause Block for 15 Minutes", WidgetTheme.BrushAmberBright, true, delegate
                {
                    HandlePauseBlocked15Minutes(b);
                }));
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Allow Process (Permanent)", WidgetTheme.BrushEmerald, true, delegate
                {
                    AllowFromSelectedBlocked("Process", 0);
                }));
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Allow IP (Permanent)", WidgetTheme.BrushCyan, !string.IsNullOrEmpty(b.RemoteIp), delegate
                {
                    AllowFromSelectedBlocked("Ip", 0);
                }));
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Ignore Repetitive UI Noise (Keep WFP Blocking Active)", WidgetTheme.BrushTextSecondary, true, delegate
                {
                    HandleIgnoreRowClicked(b);
                }));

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

                ContextMenu cm = WidgetTheme.MakeBlueTeamContextMenu();
                string procLbl = !string.IsNullOrEmpty(c.ProcessDisplay)
                    ? (" [" + c.ProcessDisplay + (c.ProcessId > 0 ? (" PID " + c.ProcessId) : "") + "]")
                    : "";
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "Analyze Process, Service, Registry & Binary (Traffic Analysis)" + procLbl,
                    WidgetTheme.BrushEmerald,
                    true,
                    delegate { InvestigateProcessAndOpenForensics(c.ProcessId, c.ProcessDisplay, c.ProcessPath); }));

                if (c.CanViewCert)
                {
                    cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Inspect TLS X.509 Certificate", WidgetTheme.BrushCyan, true, delegate
                    {
                        OpenCertificateInspector(c);
                    }));
                }

                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Remote IP (" + (c.RemoteIp ?? "—") + ")", WidgetTheme.BrushTextPrimary, !string.IsNullOrEmpty(c.RemoteIp), delegate
                {
                    Clipboard.SetText(c.RemoteIp ?? "");
                    SetFooterNotice("Copied Remote IP -> " + c.RemoteIp);
                }));
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Historical Audit Record", WidgetTheme.BrushTextSecondary, true, delegate
                {
                    Clipboard.SetText(string.Format("{0} | {1} | {2} | {3} (PID {4}) | {5} -> {6} | {7} [{8}] | {9}",
                        c.DateTimeLocal, c.Direction, c.ServiceLabel, c.ProcessDisplay, c.ProcessId, c.SourceEndpoint, c.DestinationEndpoint, c.Domain, c.CountryCode, c.Verdict));
                    SetFooterNotice("Copied historical log record to clipboard.");
                }));
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Quick Block Endpoint...", WidgetTheme.BrushCrimsonBright, !string.IsNullOrEmpty(c.RemoteIp), delegate
                {
                    OpenQuickBlockWindow(c.RemoteIp ?? "");
                }));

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

                ContextMenu cm = WidgetTheme.MakeBlueTeamContextMenu();
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "Analyze Process, Service, Registry & Binary (Traffic Analysis)",
                    WidgetTheme.BrushEmerald,
                    true,
                    delegate { InvestigateLanPeerProcess(p); }));
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Peer IP & MAC (" + (p.PeerIp ?? "") + ")", WidgetTheme.BrushCyan, true, delegate
                {
                    Clipboard.SetText((p.PeerIp ?? "") + " | " + (p.MacAddress ?? ""));
                    SetFooterNotice("Copied LAN Peer IP & MAC to clipboard.");
                }));
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Full LAN Peer Summary", WidgetTheme.BrushTextSecondary, true, delegate
                {
                    Clipboard.SetText(string.Format("{0} | {1} | {2} | Services: {3} | Process: {4} | NIC: {5} [{6}] | MAC: {7}",
                        p.PeerIp, p.ScopeBadge, p.NeighborState, p.ActiveServices, p.ProcessSummary, p.InterfaceName, p.FirewallProfile, p.MacAddress));
                    SetFooterNotice("Copied full LAN peer summary to clipboard.");
                }));
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Quick Block Peer IP...", WidgetTheme.BrushCrimsonBright, !string.IsNullOrEmpty(p.PeerIp), delegate
                {
                    OpenQuickBlockWindow(p.PeerIp ?? "");
                }));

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
            _ignoredGrid.Columns.Add(WidgetTheme.MakeAutoCol("Created", "CreatedLocal", true, 136, 190));
            _ignoredGrid.Columns.Add(WidgetTheme.MakeAutoCol("Enforcement Status", "Note", false, 180, 380));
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
            bar.Children.Add(restoreBtn);
            Grid.SetRow(bar, 2);
            panel.Children.Add(bar);

            return panel;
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
                    if (r != null && !string.IsNullOrEmpty(r.Message))
                    {
                        SetFooterNotice(r.Message);
                    }
                },
                null);
        }

        private void OnAckAlertsClicked()
        {
            ClearMinimizedBlockFlashAlert();
            SendBackendCommandAsync(new IpcRequest { Command = "ACK_ALERTS" }, delegate(IpcResponse r)
            {
                if (r != null && r.Snapshot != null)
                {
                    _lastSnapshot = r.Snapshot;
                }
                else if (_lastSnapshot != null && _lastSnapshot.Policy != null)
                {
                    _lastSnapshot.LastAckUtcIso = DateTime.UtcNow.ToString("o");
                    _lastSnapshot.Policy.LastAckUtcIso = _lastSnapshot.LastAckUtcIso;
                    _lastSnapshot.UnackedBlockedOutbound = 0;
                    _lastSnapshot.UnackedBlockedInbound = 0;
                }
                // Switch view cleanly to post-Ack unread items (operator can re-check "Show Ack'd History" anytime)
                _showAckedBlockedHistory = false;
                if (_chkShowAckedHistory != null)
                {
                    _suppressCheckEvents = true;
                    _chkShowAckedHistory.IsChecked = false;
                    _suppressCheckEvents = false;
                }
                ApplySnapshotToUi();
                SetFooterNotice(r != null && !string.IsNullOrEmpty(r.Message)
                    ? (r.Message + " — Toggle \"Show Ack'd History\" anytime to inspect previous events.")
                    : "Acknowledged unread alerts.");
            });
        }

        // --- TAB 2: LOGGING PAGE WITH PINNED / COLLAPSIBLE BLUE TEAM DROP-DOWN ROW ---
        private Grid BuildLoggingPanel()
        {
            Grid panel = new Grid();
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 0: Pinned/Collapsible Drop-Down Filter Bar
            panel.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // 1: Logs DataGrid
            panel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 2: Summary & Export / Clear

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
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(136) }); // From
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(136) }); // To
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(138) }); // Services
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) }); // DST
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) }); // DOMAIN
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.9, GridUnitType.Star) }); // Process

            AddInlineLabel(fRow1, 0, "From:");
            _logFromBox = MakeLogInputBox(DateTime.Now.Date.ToString("yyyy-MM-dd 00:00"), "Start Date/Time (YYYY-MM-DD HH:mm) or empty");
            Grid.SetColumn(_logFromBox, 1);
            fRow1.Children.Add(_logFromBox);

            AddInlineLabel(fRow1, 2, "To:");
            _logToBox = MakeLogInputBox(DateTime.Now.Date.ToString("yyyy-MM-dd 23:59"), "End Date/Time (YYYY-MM-DD HH:mm) or empty");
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

            // Row 2: History of Specific Hours / Days + Verdict / Dir + Scan / Reset
            Grid fRow2 = new Grid();
            fRow2.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fRow2.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            fRow2.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock histLbl = WidgetTheme.MakeSingleLineText("History:", 11.0, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            histLbl.Margin = new Thickness(0, 0, 6, 0);
            Grid.SetColumn(histLbl, 0);
            fRow2.Children.Add(histLbl);

            WrapPanel historyPills = new WrapPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            historyPills.Children.Add(MakeHistoryPresetBtn("1h", delegate { ApplyRelativeHistoryHours(1); }));
            historyPills.Children.Add(MakeHistoryPresetBtn("3h", delegate { ApplyRelativeHistoryHours(3); }));
            historyPills.Children.Add(MakeHistoryPresetBtn("6h", delegate { ApplyRelativeHistoryHours(6); }));
            historyPills.Children.Add(MakeHistoryPresetBtn("12h", delegate { ApplyRelativeHistoryHours(12); }));
            historyPills.Children.Add(MakeHistoryPresetBtn("24h", delegate { ApplyRelativeHistoryHours(24); }));
            historyPills.Children.Add(MakeHistoryPresetBtn("Today", delegate
            {
                DateTime d = DateTime.Now.Date;
                _logFromBox.Text = d.ToString("yyyy-MM-dd 00:00");
                _logToBox.Text = d.ToString("yyyy-MM-dd 23:59");
                ExecuteLogScan();
            }));
            historyPills.Children.Add(MakeHistoryPresetBtn("Yesterday", delegate
            {
                DateTime y = DateTime.Now.Date.AddDays(-1);
                _logFromBox.Text = y.ToString("yyyy-MM-dd 00:00");
                _logToBox.Text = y.ToString("yyyy-MM-dd 23:59");
                ExecuteLogScan();
            }));
            historyPills.Children.Add(MakeHistoryPresetBtn("3 Days", delegate { ApplyRelativeHistoryDays(3); }));
            historyPills.Children.Add(MakeHistoryPresetBtn("7 Days", delegate { ApplyRelativeHistoryDays(7); }));
            historyPills.Children.Add(MakeHistoryPresetBtn("30 Days", delegate { ApplyRelativeHistoryDays(30); }));
            historyPills.Children.Add(MakeHistoryPresetBtn("All History", delegate
            {
                _logFromBox.Text = "";
                _logToBox.Text = "";
                ExecuteLogScan();
            }));
            Grid.SetColumn(historyPills, 1);
            fRow2.Children.Add(historyPills);

            StackPanel scanControls = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            _logVerdictCycleBtn = WidgetTheme.MakeTacticalButton("Verdict: ALL", WidgetTheme.BrushCyan, WidgetTheme.BrushInputBg, WidgetTheme.BrushBorder, new Thickness(8, 3, 8, 3));
            _logVerdictCycleBtn.Margin = new Thickness(6, 0, 5, 0);
            _logVerdictCycleBtn.Click += delegate
            {
                _logVerdictIdx = (_logVerdictIdx + 1) % LogVerdicts.Length;
                RebuildSelectorLabel(_logVerdictCycleBtn, "Verdict: " + LogVerdicts[_logVerdictIdx]);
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
                _logFromBox.Text = "";
                _logToBox.Text = "";
                _logServiceCombo.Text = "All Services";
                _logDstBox.Text = "";
                _logDomainBox.Text = "";
                _logProcessBox.Text = "";
                _logVerdictIdx = 0;
                _logDirIdx = 0;
                RebuildSelectorLabel(_logVerdictCycleBtn, "Verdict: ALL");
                RebuildSelectorLabel(_logDirCycleBtn, "Dir: ALL");
                ExecuteLogScan();
            };

            scanControls.Children.Add(_logVerdictCycleBtn);
            scanControls.Children.Add(_logDirCycleBtn);
            scanControls.Children.Add(scanBtn);
            scanControls.Children.Add(resetBtn);
            Grid.SetColumn(scanControls, 2);
            fRow2.Children.Add(scanControls);

            filterStack.Children.Add(fRow2);
            _logFilterExpandedCard.Child = filterStack;
            filterHost.Children.Add(_logFilterExpandedCard);

            Grid.SetRow(filterHost, 0);
            panel.Children.Add(filterHost);

            // Row 1: Logging Results DataGrid
            _loggingGrid = new DataGrid();
            RegisterSortableAutoGrid(_loggingGrid);
            _loggingGrid.Columns.Add(WidgetTheme.MakeAutoCol("Date & Time", "DateTimeLocal", true, 138, 190));
            _loggingGrid.Columns.Add(WidgetTheme.MakeAutoCol("Dir", "Direction", true, 44, 75));
            _loggingGrid.Columns.Add(WidgetTheme.MakeAutoCol("Service", "ServiceLabel", true, 92, 165));
            _loggingGrid.Columns.Add(WidgetTheme.MakeAutoCol("Process", "ProcessDisplay", false, 95, 220));
            _loggingGrid.Columns.Add(WidgetTheme.MakeAutoCol("PID", "ProcessId", true, 48, 80));
            _loggingGrid.Columns.Add(WidgetTheme.MakeAutoCol("SRC", "SourceEndpoint", true, 122, 220));
            _loggingGrid.Columns.Add(WidgetTheme.MakeAutoCol("DST", "DestinationEndpoint", true, 122, 220));
            _loggingGrid.Columns.Add(BuildDomainWithCertColumn(OpenCertificateInspector));
            _loggingGrid.Columns.Add(BuildCertStatusColumn("TlsCertDetail"));
            _loggingGrid.Columns.Add(WidgetTheme.MakeAutoCol("CC", "CountryCode", true, 44, 70));
            _loggingGrid.Columns.Add(BuildProfileColumn());
            _loggingGrid.Columns.Add(WidgetTheme.MakeAutoCol("Reason / Org", "Reason", false, 120, 300));
            _loggingGrid.Columns.Add(BuildFirewallActionColumn("Verdict", HandleConnectionFirewallToggle, null));
            _loggingGrid.MouseDoubleClick += delegate
            {
                ConnectionRecord sel = _loggingGrid.SelectedItem as ConnectionRecord;
                if (sel != null) InvestigateProcessAndOpenForensics(sel.ProcessId, sel.ProcessDisplay, sel.ProcessPath);
            };
            AttachLoggingGridContextMenu(_loggingGrid);

            Grid.SetRow(_loggingGrid, 1);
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
            analyzeLogBtn.Margin = new Thickness(0, 0, 6, 0);
            analyzeLogBtn.Click += delegate
            {
                ConnectionRecord sel = _loggingGrid.SelectedItem as ConnectionRecord;
                if (sel == null && _loggingGrid.Items.Count > 0) sel = _loggingGrid.Items[0] as ConnectionRecord;
                if (sel != null) InvestigateProcessAndOpenForensics(sel.ProcessId, sel.ProcessDisplay, sel.ProcessPath);
            };
            logBtns.Children.Add(analyzeLogBtn);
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

            Grid.SetRow(bottomRow, 2);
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

        private void ApplyRelativeHistoryHours(int hours)
        {
            DateTime now = DateTime.Now;
            DateTime start = now.AddHours(-hours);
            _logFromBox.Text = start.ToString("yyyy-MM-dd HH:mm");
            _logToBox.Text = now.ToString("yyyy-MM-dd HH:mm");
            ExecuteLogScan();
        }

        private void ApplyRelativeHistoryDays(int days)
        {
            DateTime now = DateTime.Now;
            DateTime start = now.AddDays(-days);
            _logFromBox.Text = start.ToString("yyyy-MM-dd HH:mm");
            _logToBox.Text = now.ToString("yyyy-MM-dd HH:mm");
            ExecuteLogScan();
        }

        public void ExecuteLogScan()
        {
            if (_loggingShowcaseLocked || _loggingGrid == null) return;

            DateTime? startLocal = null;
            DateTime? endLocal = null;
            string fromRaw = (_logFromBox.Text ?? "").Trim();
            string toRaw = (_logToBox.Text ?? "").Trim();

            DateTime parsedFrom;
            if (!string.IsNullOrEmpty(fromRaw))
            {
                if (!DateTime.TryParse(fromRaw, out parsedFrom))
                {
                    _loggingSummaryText.Text = "Invalid From Date/Time (use YYYY-MM-DD HH:mm, e.g. " + DateTime.Now.ToString("yyyy-MM-dd 08:00") + ").";
                    return;
                }
                startLocal = parsedFrom;
            }
            DateTime parsedTo;
            if (!string.IsNullOrEmpty(toRaw))
            {
                if (!DateTime.TryParse(toRaw, out parsedTo))
                {
                    _loggingSummaryText.Text = "Invalid To Date/Time (use YYYY-MM-DD HH:mm, e.g. " + DateTime.Now.ToString("yyyy-MM-dd 23:59") + ").";
                    return;
                }
                if (toRaw.Length <= 16) parsedTo = parsedTo.AddSeconds(59);
                endLocal = parsedTo;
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
            List<ConnectionRecord> toBind = _currentLogResults;
            if (!string.IsNullOrEmpty(q))
            {
                toBind = new List<ConnectionRecord>();
                for (int i = 0; i < _currentLogResults.Count; i++)
                {
                    ConnectionRecord c = _currentLogResults[i];
                    if (MatchesQuery(q, c.DateTimeLocal, c.ServiceLabel, c.ProcessDisplay, c.SourceEndpoint, c.DestinationEndpoint, c.Domain, c.CountryCode, c.Reason, c.Verdict))
                        toBind.Add(c);
                }
            }

            BindGridPreservingSort(_loggingGrid, toBind);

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

            // Section 1: Built-in Default Regional & TLD Checkboxes (Cannot be deleted; uncheck to disable)
            TextBlock builtInHdr = WidgetTheme.MakeSingleLineText(
                "DEFAULT REGIONAL & TLD BLOCK POLICIES  (BUILT-IN — UNCHECK TO DISABLE BLOCK)",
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

            togglesWrap.Children.Add(_chkChina);
            togglesWrap.Children.Add(_chkRussia);
            togglesWrap.Children.Add(_chkIran);
            togglesWrap.Children.Add(_chkMiddleEast);
            togglesWrap.Children.Add(_chkApac);
            togglesWrap.Children.Add(_chkDomains);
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
            _countryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Country / Territory", "Name", false, 150, 320));
            _countryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Regional Group", "GroupLabel", false, 130, 260));
            _countryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Policy Origin", "DefaultPolicyLabel", false, 150, 300));
            _countryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Effective Verdict", "ActiveStatusLabel", true, 135, 220));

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
            bottomBar.Children.Add(resetPolicyBtn);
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
                Padding = new Thickness(12, 9, 12, 9),
                Margin = new Thickness(0, 0, 0, 8)
            };
            Grid sysGrid = new Grid();
            sysGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            sysGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _sysDiagSummary = new TextBlock
            {
                Foreground = WidgetTheme.BrushTextPrimary,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.5,
                TextWrapping = TextWrapping.Wrap,
                VerticalAlignment = VerticalAlignment.Center
            };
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
                if (Directory.Exists(logsDir)) Process.Start("explorer.exe", logsDir);
            };
            sysBtns.Children.Add(exportCsvBtn);
            sysBtns.Children.Add(openLogsBtn);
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

        // --- TAB 5: FORENSICS PAGE (Movable, Expandable, Reboot-Persistent Cards + Flow Chart Graph) ---
        private Grid BuildForensicsPanel()
        {
            _forensicsWorkspace = new ForensicsWorkspaceControl(
                this,
                RunForensicInvestigation,
                SetFooterNotice,
                null);
            return _forensicsWorkspace;
        }

        public void InvestigateProcessAndOpenForensics(int pid, string processDisplay, string processPath)
        {
            SelectTab(5);
            if (_forensicsWorkspace != null)
            {
                _forensicsWorkspace.SetSearchTargetDisplay(pid, processDisplay, processPath);
            }
            RunForensicInvestigation(pid, processDisplay, processPath);
        }

        private void RunForensicInvestigation(int pid, string processName, string processPath)
        {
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
                    report = ProcessForensicsAnalyzer.Analyze(pid, processName ?? "", processPath ?? "", engCopy, baseDirCopy, snapCopy);
                }
                catch (Exception ex)
                {
                    errMsg = ex.Message;
                }

                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_forceExit) return;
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
            return _settingsWorkspace;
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
                    if (r != null && r.SoftwareLogsReport != null && _settingsWorkspace != null)
                    {
                        _settingsWorkspace.ApplyReport(r.SoftwareLogsReport);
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
                    if (r != null && r.SoftwareLogsReport != null && _settingsWorkspace != null)
                    {
                        _settingsWorkspace.ApplyReport(r.SoftwareLogsReport);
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
                            SetFooterNotice("Access Logging: " + r.AccessReport.StatusNote);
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
                artFrame.MouseLeftButtonUp += delegate { OpenExternalUrl("https://github.com/CROWInnovations/WinSecurePC"); };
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
            pqcBlurb.Inlines.Add(new Run("Post-Quantum Cryptography") { FontWeight = FontWeights.Bold, Foreground = Brushes.White });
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
                "Traffic Analysis & Lineage Graph", "PE SHA-256 · Registry · Web Frames",
                "Interactive collapsible flow graph correlating PID/PPID trees, Windows services, registry persistence, and browser ad-frames.", true);

            AddAboutArchitectureItem(archGrid, 1, 2, "◈", WidgetTheme.BrushAmber, WidgetTheme.BrushAmberDim,
                "Multi-View Access Topology", "RDP 3389 · OpenSSH 22 · UAC 4672",
                "Tiered, Waterfall, and Host Core Orbit maps tracking remote sessions, KVM console logons, and privilege token switches.", true);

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
                req.UserAgent = "WinSecurePC/" + AppConstants.Version;
                req.Accept = "application/vnd.github+json";
                req.Timeout = 6000;
                req.ReadWriteTimeout = 6000;
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                using (Stream st = resp.GetResponseStream())
                {
                    if (st == null) return null;
                    using (StreamReader sr = new StreamReader(st, Encoding.UTF8))
                    {
                        string body = sr.ReadToEnd();
                        Match m = Regex.Match(body ?? "", "\"" + Regex.Escape(jsonKey) + "\"\\s*:\\s*\"([^\"]+)\"");
                        if (m.Success) return m.Groups[1].Value;
                    }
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
        }

        private static void OpenExternalUrl(string url)
        {
            try
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = url,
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
            FirewallEventRecord sel = _blockedGrid.SelectedItem as FirewallEventRecord;
            if (sel == null)
            {
                SetFooterNotice("Select a blocked event row first.");
                return;
            }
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
        }

        private static void RebuildSelectorLabel(Button btn, string label)
        {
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
            int mins = _allowDurationIdx == 0 ? 15 : 0;
            _allowValueBox.Text = "";
            AddAllowEntry(kind, val, mins, "Manual operator exemption");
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
            if (tabIndex == 0) return WidgetTheme.BrushEmerald;
            if (tabIndex == 1) return WidgetTheme.BrushCrimson;
            if (tabIndex == 2) return WidgetTheme.BrushCyan;
            if (tabIndex == 3) return WidgetTheme.BrushEmerald;
            if (tabIndex == 4) return WidgetTheme.BrushCyan;
            if (tabIndex == 5) return WidgetTheme.BrushCrimsonBright;
            if (tabIndex == 6) return WidgetTheme.BrushEmerald;
            if (tabIndex == 7) return WidgetTheme.BrushEmerald;
            if (tabIndex == 8) return WidgetTheme.BrushAmber;
            if (tabIndex == 9) return WidgetTheme.BrushCyan;
            if (tabIndex == 10) return WidgetTheme.BrushEmerald;
            return WidgetTheme.BrushCyan;
        }

        public void SelectTab(int index)
        {
            if (index < 0 || index >= _tabPanels.Length) index = 0;
            _activeTabIndex = index;

            if (_cardDeckFrontBorder != null)
            {
                _cardDeckFrontBorder.BorderBrush = GetDeckTabAccent(index);
                _cardDeckFrontBorder.CornerRadius = index == 0 ? new CornerRadius(0, 7, 7, 7) : new CornerRadius(7, 7, 7, 7);
            }

            // Show Tactical Sub-Toolbar on table/policy views; keep full vertical space on full-deck workspaces (Traffic Analysis, Access Logging, Settings, About)
            if (_tacticalSubToolbar != null)
            {
                bool showSubBar = (index == 0 || index == 1 || index == 2 || index == 3 || index == 4 || index == 7 || index == 8);
                _tacticalSubToolbar.Visibility = showSubBar ? Visibility.Visible : Visibility.Collapsed;
            }

            for (int i = 0; i < _tabPanels.Length; i++)
            {
                bool active = i == index;
                _tabPanels[i].Visibility = active ? Visibility.Visible : Visibility.Collapsed;

                Brush acc = GetDeckTabAccent(i);
                _tabButtons[i].Background = active ? WidgetTheme.BrushCardBg : WidgetTheme.BrushHeaderBg;
                _tabButtons[i].BorderBrush = active ? acc : WidgetTheme.BrushBorder;
                _tabButtons[i].Foreground = active ? acc : WidgetTheme.BrushTextSecondary;
                _tabButtons[i].BorderThickness = active ? new Thickness(1, 2.2, 1, 0) : new Thickness(1, 1, 1, 0);
                _tabButtons[i].Margin = active ? new Thickness(0, 0, 2, -1) : new Thickness(0, 2, 2, 0);
                Panel.SetZIndex(_tabButtons[i], active ? 10 : 2);
            }

            ApplyGridsFromSnapshot(true);
            if (index == 2 && !_loggingShowcaseLocked)
            {
                ExecuteLogScan();
            }
            else if (index == 5)
            {
                RefreshForensicTargetCombo();
            }
            else if (index == 9 && !_accessShowcaseLocked)
            {
                if (_accessWorkspace != null)
                {
                    _accessWorkspace.RequestQueryNow(false);
                }
            }
            else if (index == 10 && !_settingsShowcaseLocked)
            {
                string selStream = _settingsWorkspace != null ? _settingsWorkspace.SelectedStreamFile : "winsecurepc-app.log";
                RequestLoadSoftwareLogStream(selStream);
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
                CornerRadius = _isBannerMode ? new CornerRadius(8) : new CornerRadius(_isFullScreen ? 0 : 10),
                GlassFrameThickness = new Thickness(0),
                ResizeBorderThickness = (_isBannerMode || _isFullScreen) ? new Thickness(0) : new Thickness(6),
                UseAeroCaptionButtons = false
            };
            WindowChrome.SetWindowChrome(this, chrome);
        }

        private void CaptureCurrentExpandedBounds()
        {
            if (_isBannerMode || _isHiddenInTray) return;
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

        public void MinimizeToAlwaysOnTopBanner()
        {
            CaptureCurrentExpandedBounds();
            if (_isFullScreen)
            {
                _isFullScreen = false;
                UpdateFullScreenButtonGlyph();
            }

            _isHiddenInTray = false;
            _isBannerMode = true;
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
                ApplyWindowModeLayout(false, !_hasSavedBannerPosition);
                Show();
                EnsureMessageHwndForTray();
            }
            finally
            {
                _suppressSizeTracking = false;
            }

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
                ApplyWindowChromeForCurrentMode();
                ApplyWindowModeLayout(!_hasSavedExpandedPosition, false);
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

            if (!_initialAutoWidthApplied && !_isFullScreen)
            {
                _initialAutoWidthApplied = true;
                AutoFitWindowWidthToDisplayedColumns(true);
            }
            else if (!_isFullScreen && !_hasSavedExpandedPosition)
            {
                AutoFitWindowWidthToDisplayedColumns(false);
            }

            Activate();
        }

        public void HideToSystemTray()
        {
            CaptureCurrentExpandedBounds();
            if (_isFullScreen)
            {
                _isFullScreen = false;
                UpdateFullScreenButtonGlyph();
            }

            _isBannerMode = false;
            _isHiddenInTray = true;
            if (_uiTimer != null)
            {
                _uiTimer.Interval = TimeSpan.FromMilliseconds(1500);
            }
            ClearMinimizedBlockFlashAlert();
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
        }

        private void UpdateFullScreenButtonGlyph()
        {
            if (_expFullScreenBtn == null) return;
            RebuildSelectorLabel(_expFullScreenBtn, _isFullScreen ? "❐" : "□");
            _expFullScreenBtn.ToolTip = _isFullScreen ? "Restore Window Size" : "Full Screen";
        }

        private void UpdateBannerAutoSizeAndBounds(bool snapBottomRight)
        {
            if (!_isBannerMode || _outerBorder == null) return;
            Rect work = GetCurrentMonitorWorkArea();

            _outerBorder.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
            Size desired = _outerBorder.DesiredSize;
            double bannerW = Math.Ceiling(WidgetTheme.ClampSafe(Math.Max(310.0, desired.Width + 4.0), 260.0, Math.Max(260.0, work.Width - 20.0)));
            double bannerH = Math.Ceiling(WidgetTheme.ClampSafe(Math.Max(38.0, desired.Height + 2.0), 36.0, 46.0));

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
                MaxHeight = bannerH + 4.0;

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
                    _outerBorder.BorderThickness = new Thickness(1.2);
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
                    _outerBorder.BorderThickness = new Thickness(1.2);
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
            RedrawAllSparklines();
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
            _trayContextMenu.Items.Add("Open Traffic Analysis", null, delegate
            {
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    ExpandToMainWindow();
                    SelectTab(5);
                }));
            });
            _trayContextMenu.Items.Add("Open Access Logging", null, delegate
            {
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    ExpandToMainWindow();
                    SelectTab(9);
                }));
            });
            _trayContextMenu.Items.Add("Open Logging & Scanner", null, delegate
            {
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    ExpandToMainWindow();
                    SelectTab(2);
                }));
            });
            _trayContextMenu.Items.Add("Open Settings & Log Policy", null, delegate
            {
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    ExpandToMainWindow();
                    SelectTab(10);
                }));
            });
            _trayContextMenu.Items.Add("-");
            _trayContextMenu.Items.Add("Export CSV Log", null, delegate { Dispatcher.BeginInvoke(new Action(delegate { OnExportCsvClicked(null, null); })); });
            _trayContextMenu.Items.Add("-");
            _trayContextMenu.Items.Add("Exit Tray Icon (Admin)", null, delegate
            {
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (EnsureAdminAuthorizedInteractive("Close WinSecurePC desktop guard"))
                    {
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
            if (_trayIcon == null || _currentTrayState == nextState) return;
            _currentTrayState = nextState;
            System.Drawing.Icon old = _trayIcon.Icon;
            _trayIcon.Icon = TrayShieldIconRenderer.CreateTrayIcon(nextState);
            if (old != null)
            {
                try { old.Dispose(); } catch { }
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
                        if (_forceExit || (_uiTimer != null && !_uiTimer.IsEnabled)) return;
                        _lastSnapshot = r.Snapshot;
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

        private void ApplySnapshotToUi()
        {
            TelemetrySnapshot s = _lastSnapshot;
            if (s == null) return;

            SolidColorBrush modeFg;
            SolidColorBrush modeBg;
            ShieldVisualState shieldState;
            string modeLabel = s.EngineMode ?? "TRACKING";

            bool serviceRunning = _usingRemoteService || _showcaseServiceMode;
            bool isMonitorNow = s.MonitorRemainingSeconds > 0 || modeLabel.StartsWith("MONITOR");
            if (isMonitorNow)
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
                shieldState = s.TotalBlockedOutbound > 0 ? ShieldVisualState.MonitorOrAlert : ShieldVisualState.Enforcing;
                modeLabel = "SERVICE ON";
            }
            else if (s.WfpKernelActive)
            {
                modeFg = WidgetTheme.BrushEmerald;
                modeBg = WidgetTheme.BrushEmeraldDim;
                shieldState = s.TotalBlockedOutbound > 0 ? ShieldVisualState.MonitorOrAlert : ShieldVisualState.Enforcing;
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
            if (_trayIcon != null)
            {
                _trayIcon.Text = serviceRunning
                    ? "WinSecurePC — Service Running (Enforcing)"
                    : "WinSecurePC Firewall Guard";
            }
            if (_trayStatusMenuItem != null)
            {
                _trayStatusMenuItem.Text = serviceRunning
                    ? "Service: WinSecurePCService (Running)"
                    : "Mode: Standalone Desktop Engine";
            }

            _steadyModeShieldBrush = modeFg;
            _steadyTrayShieldState = shieldState;

            EvaluateBlockedTrafficFlashTriggers(s);
            bool activelyFlashingBanner = _isBannerMode && (DateTime.UtcNow < _outboundFlashUntilUtc || DateTime.UtcNow < _inboundFlashUntilUtc);
            if (!activelyFlashingBanner)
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
            string ipTag = !string.IsNullOrEmpty(localIp) ? (" · " + localIp) : "";
            string linkSpd = !string.IsNullOrEmpty(s.ActiveInterfaceLinkSpeed) && s.ActiveInterfaceLinkSpeed != "—"
                ? (" · " + s.ActiveInterfaceLinkSpeed)
                : "";
            string vpnTag = s.VpnTunnelDetected && !string.Equals(s.VpnAdapterName, nicName, StringComparison.OrdinalIgnoreCase)
                ? (" + VPN:" + s.VpnAdapterName)
                : "";
            _expNicText.Text = nicName + ipTag + linkSpd + vpnTag;
            _expNicPill.ToolTip = string.Format("Interface: {0}{1}\nLocal IP: {2}\nAdapter: {3}",
                nicName, linkSpd,
                string.IsNullOrEmpty(localIp) ? "—" : localIp,
                string.IsNullOrEmpty(s.ActiveInterfaceDescription) ? nicName : s.ActiveInterfaceDescription);

            string rxTxt = !string.IsNullOrEmpty(s.DataRateRxText) ? s.DataRateRxText : "↓ 0 B/s";
            string txTxt = !string.IsNullOrEmpty(s.DataRateTxText) ? s.DataRateTxText : "↑ 0 B/s";
            _expRxSpeedText.Text = rxTxt;
            _expTxSpeedText.Text = txTxt;
            _expSpeedPill.ToolTip = string.Format("Real-Time Interface Throughput ({0}{1}): {2}  {3}", nicName, ipTag, rxTxt, txTxt);

            string activeProf = !string.IsNullOrEmpty(s.ActiveFirewallProfile) ? s.ActiveFirewallProfile : "Public";
            bool profFwOn = s.ActiveProfileFirewallOn;
            _expProfileText.Text = string.Format("{0} · {1}", activeProf, profFwOn ? "ON" : "OFF");
            _expProfileText.Foreground = profFwOn ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCrimson;
            _expProfileBadge.BorderBrush = profFwOn ? WidgetTheme.BrushBorder : WidgetTheme.BrushCrimson;

            string fwBannerText = profFwOn
                ? string.Format("FW: {0}", activeProf)
                : string.Format("FW: {0} (OFF)", activeProf);
            string activeBannerText = string.Format("Active: {0}", s.ActiveAllowedConnections);
            string outBannerText = string.Format("Out: {0}", s.TotalBlockedOutbound);
            string inBannerText = string.Format("In: {0}", s.TotalBlockedInbound);

            _bannerFwVal.Text = fwBannerText;
            _bannerFwVal.Foreground = profFwOn ? WidgetTheme.BrushCyan : WidgetTheme.BrushCrimson;
            _bannerActiveVal.Text = activeBannerText;
            _bannerOutBlockVal.Text = outBannerText;
            _bannerInBlockVal.Text = inBannerText;

            string nextBannerSig = string.Concat(fwBannerText, "|", activeBannerText, "|", outBannerText, "|", inBannerText);
            if (!string.Equals(_lastBannerTextSig, nextBannerSig, StringComparison.Ordinal))
            {
                _lastBannerTextSig = nextBannerSig;
                if (_isBannerMode)
                {
                    UpdateBannerAutoSizeAndBounds(false);
                }
            }
            SyncBannerFlashTimerState(false);

            _cardAllowedVal.Text = s.ActiveAllowedConnections.ToString("N0");
            _cardAllowedSub.Text = string.Format("{0:N0} sessions logged", s.TotalTrackedSession);

            bool hasAckWatermark = !string.IsNullOrEmpty(s.LastAckUtcIso) || (s.Policy != null && !string.IsNullOrEmpty(s.Policy.LastAckUtcIso));
            _cardOutBlockVal.Text = s.TotalBlockedOutbound.ToString("N0");
            _cardOutBlockSub.Text = hasAckWatermark
                ? (s.UnackedBlockedOutbound > 0 ? (s.UnackedBlockedOutbound + " new unack'd") : "All ack'd · View")
                : (s.TotalBlockedOutbound > 0 ? "Outbound geo/TLD blocks!" : "Zero outbound leaks");

            _cardInBlockVal.Text = s.TotalBlockedInbound.ToString("N0");
            _cardInBlockSub.Text = hasAckWatermark
                ? (s.UnackedBlockedInbound > 0 ? (s.UnackedBlockedInbound + " new unack'd") : "All ack'd · View")
                : "Inbound perimeter drops";

            if (_tabButtons != null && _tabButtons.Length > 8)
            {
                int lanCnt = s.ActiveLanPeers != null ? s.ActiveLanPeers.Count : 0;
                int igRulesCnt = (s.Policy != null && s.Policy.IgnoredRules != null) ? s.Policy.IgnoredRules.Count : 0;
                string nextLanLbl = lanCnt > 0 ? ("Local Network (" + lanCnt + ")") : "Local Network (LAN)";
                string nextIgLbl = igRulesCnt > 0 ? ("Ignored (" + igRulesCnt + ")") : "Ignored";
                if (!string.Equals(_lastLanTabLabel, nextLanLbl, StringComparison.Ordinal))
                {
                    _lastLanTabLabel = nextLanLbl;
                    Button freshLan = WidgetTheme.MakeCardDeckTabButton(nextLanLbl, _tabButtons[7].Foreground, _tabButtons[7].Background, _tabButtons[7].BorderBrush, _tabButtons[7].Padding);
                    _tabButtons[7].Template = freshLan.Template;
                }
                if (!string.Equals(_lastIgnoredTabLabel, nextIgLbl, StringComparison.Ordinal))
                {
                    _lastIgnoredTabLabel = nextIgLbl;
                    Button freshIg = WidgetTheme.MakeCardDeckTabButton(nextIgLbl, _tabButtons[8].Foreground, _tabButtons[8].Background, _tabButtons[8].BorderBrush, _tabButtons[8].Padding);
                    _tabButtons[8].Template = freshIg.Template;
                }
            }

            if (_hdrAckAlertsBtn != null)
            {
                long unacked = Math.Max(0, s.UnackedBlockedOutbound) + Math.Max(0, s.UnackedBlockedInbound);
                string ackText = unacked > 0 ? ("✓ Ack Alerts (" + unacked + ")") : "✓ Ack Alerts";
                Button ackStyled = unacked > 0
                    ? WidgetTheme.MakeTacticalButton(ackText, WidgetTheme.BrushAmberBright, WidgetTheme.BrushAmberDim, WidgetTheme.BrushAmber, new Thickness(9, 2, 9, 2))
                    : WidgetTheme.MakeTacticalButton(ackText, WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(9, 2, 9, 2));
                _hdrAckAlertsBtn.Template = ackStyled.Template;
                _hdrAckAlertsBtn.Foreground = unacked > 0 ? WidgetTheme.BrushAmberBright : WidgetTheme.BrushEmerald;
            }

            _cardPrimaryGeoVal.Text = string.Format("{0} · {1} · {2}", s.BlockedChina, s.BlockedRussia, s.BlockedIran);
            _cardRegionalGeoVal.Text = string.Format("{0} · {1} · {2}", s.BlockedMiddleEast, s.BlockedAsiaPacific, s.BlockedDomains);

            if (s.Policy != null)
            {
                _suppressCheckEvents = true;
                _chkChina.IsChecked = s.Policy.BlockChina;
                _chkRussia.IsChecked = s.Policy.BlockRussia;
                _chkIran.IsChecked = s.Policy.BlockIran;
                _chkMiddleEast.IsChecked = s.Policy.BlockMiddleEast;
                _chkApac.IsChecked = s.Policy.BlockAsiaPacific;
                _chkDomains.IsChecked = s.Policy.BlockDisallowedDomains;
                _suppressCheckEvents = false;

                RebuildCustomRegionCheckboxes(s.Policy.CustomRegions);
            }

            _sysDiagSummary.Text = string.Format(
                "Engine Backend: {0}  |  {1}\nActive NIC: {2}{3} ({4})  |  Firewall Profile: {5} ({6})  |  Throughput: {7} {8}\nTLS Cert Validator: {9} ({10} verified domains)  |  Offline GeoIP DB: {11} ({12} CC · {13:N0} v4 + {14:N0} v6 spans)",
                _usingRemoteService ? "WinSecurePCService (Named Pipe · Admin-Protected)" : "Embedded Desktop Engine",
                s.WfpStatusDetail,
                nicName,
                !string.IsNullOrEmpty(localIp) ? (" · " + localIp) : "",
                string.IsNullOrEmpty(s.ActiveInterfaceLinkSpeed) ? "Active" : s.ActiveInterfaceLinkSpeed,
                activeProf,
                profFwOn ? "ON" : "OFF",
                rxTxt,
                txTxt,
                string.IsNullOrEmpty(s.TlsEngineSummary) ? "OpenSSL / X509Chain" : s.TlsEngineSummary,
                s.TlsVerifiedDomainsCount,
                s.GeoIpBuiltUtc,
                s.GeoIpCountriesCount,
                s.WfpIpv4RangesInstalled,
                s.WfpIpv6RangesInstalled);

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
            if (_activeTabIndex == 9 && !_accessShowcaseLocked && !_isBannerMode && !_isHiddenInTray && _accessWorkspace != null)
            {
                if ((DateTime.UtcNow - _lastAccessAutoSyncUtc).TotalSeconds >= 6.0)
                {
                    _accessWorkspace.RequestQueryNow(false);
                }
            }
            RedrawAllSparklines();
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
                    if (!string.IsNullOrEmpty(q) && !MatchesQuery(q, p.PeerIp, p.MacAddress, p.ScopeBadge, p.NeighborState, p.ActiveServices, p.ProcessSummary, p.InterfaceName, p.FirewallProfile))
                        continue;
                    lanRows.Add(p);
                }
                if (_lanSummaryText != null)
                {
                    _lanSummaryText.Text = string.Format(
                        "Local Network & Virtual Switches — {0} Physical LAN Peer(s)  ·  {1} Container / VM Endpoint(s)  (Active Sockets + ARP Neighbors · Symmetric WFP Permits Active)",
                        physCount, vmCount);
                }
                BindGridPreservingSort(_lanGrid, lanRows);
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
            if (_lastSnapshot == null) return;
            DrawSparklineOnCanvas(_expSparkCanvas, _expAllowLine, _expBlockLine, _lastSnapshot.AllowedSparkline, _lastSnapshot.BlockedSparkline);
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

        private void SetFooterNotice(string msg)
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
                if (_isBannerMode)
                {
                    _outboundFlashUntilUtc = nowUtc.AddSeconds(BlockFlashDurationSeconds);
                }
            }
            if (newInBlock)
            {
                _lastInboundBlockDetectedUtc = nowUtc;
                if (_isBannerMode)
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
            bool flashOut = _isBannerMode && nowUtc < _outboundFlashUntilUtc;
            bool flashIn = _isBannerMode && nowUtc < _inboundFlashUntilUtc;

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
            bool flashOut = _isBannerMode && nowUtc < _outboundFlashUntilUtc;
            bool flashIn = _isBannerMode && nowUtc < _inboundFlashUntilUtc;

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

            // 1. Outbound block indicator (Crimson Red)
            if (_bannerOutBlockPill != null && _bannerOutBlockVal != null)
            {
                if (flashOut)
                {
                    _bannerOutBlockPill.Background = outLit ? WidgetTheme.BrushCrimsonFlashFill : WidgetTheme.BrushCrimsonDim;
                    _bannerOutBlockPill.BorderBrush = outLit ? WidgetTheme.BrushCrimsonBright : WidgetTheme.BrushBorder;
                    _bannerOutBlockVal.Foreground = outLit ? Brushes.White : WidgetTheme.BrushCrimson;
                }
                else
                {
                    _bannerOutBlockPill.Background = Brushes.Transparent;
                    _bannerOutBlockPill.BorderBrush = Brushes.Transparent;
                    _bannerOutBlockVal.Foreground = WidgetTheme.BrushCrimson;
                }
            }

            // 2. Inbound block indicator (Amber Gold)
            if (_bannerInBlockPill != null && _bannerInBlockVal != null)
            {
                if (flashIn)
                {
                    _bannerInBlockPill.Background = inLit ? WidgetTheme.BrushAmberFlashFill : WidgetTheme.BrushAmberDim;
                    _bannerInBlockPill.BorderBrush = inLit ? WidgetTheme.BrushAmberBright : WidgetTheme.BrushBorder;
                    _bannerInBlockVal.Foreground = inLit ? WidgetTheme.BrushFlashDarkText : WidgetTheme.BrushAmber;
                }
                else
                {
                    _bannerInBlockPill.Background = Brushes.Transparent;
                    _bannerInBlockPill.BorderBrush = Brushes.Transparent;
                    _bannerInBlockVal.Foreground = WidgetTheme.BrushAmber;
                }
            }

            // 3. Outer HUD border, subtle surface glow, banner shield & tray icon pulse in the active block color
            if (_outerBorder != null)
            {
                if (outLit)
                {
                    _outerBorder.BorderBrush = WidgetTheme.BrushCrimsonBright;
                    _outerBorder.Background = WidgetTheme.BrushBannerCrimsonTintBg;
                    SetBannerShieldBrush(WidgetTheme.BrushCrimsonBright);
                    UpdateTrayVisual(ShieldVisualState.BlockedOutboundAlert);
                }
                else if (inLit)
                {
                    _outerBorder.BorderBrush = WidgetTheme.BrushAmberBright;
                    _outerBorder.Background = WidgetTheme.BrushBannerAmberTintBg;
                    SetBannerShieldBrush(WidgetTheme.BrushAmberBright);
                    UpdateTrayVisual(ShieldVisualState.BlockedInboundAlert);
                }
                else
                {
                    _outerBorder.BorderBrush = WidgetTheme.BrushBorder;
                    _outerBorder.Background = WidgetTheme.BrushWindowBg;
                    SetBannerShieldBrush(_steadyModeShieldBrush);
                    UpdateTrayVisual(_steadyTrayShieldState);
                }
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
                _bannerOutBlockVal.Foreground = WidgetTheme.BrushCrimson;
            }
            if (_bannerInBlockPill != null)
            {
                _bannerInBlockPill.Background = Brushes.Transparent;
                _bannerInBlockPill.BorderBrush = Brushes.Transparent;
            }
            if (_bannerInBlockVal != null)
            {
                _bannerInBlockVal.Foreground = WidgetTheme.BrushAmber;
            }
            if (_outerBorder != null)
            {
                _outerBorder.Background = WidgetTheme.BrushWindowBg;
                _outerBorder.BorderBrush = WidgetTheme.BrushBorderBright;
            }
            SetBannerShieldBrush(_steadyModeShieldBrush);
            UpdateTrayVisual(_steadyTrayShieldState);
        }

        private void CleanupResourcesOnExit()
        {
            LiveMapPopoutWindow.CloseAllOpenWindows();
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
