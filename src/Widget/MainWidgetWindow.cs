using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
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
        private uint _wmTaskbarCreated;
        private Forms.ToolStripMenuItem _trayStatusMenuItem;
        private ConnectionTrackerEngine _localEngine;
        private bool _usingRemoteService;

        private Forms.NotifyIcon _trayIcon;
        private ShieldVisualState _currentTrayState = (ShieldVisualState)(-1);
        private bool _trayHookRegistered;
        private DateTime _lastTrayShowUtc = DateTime.MinValue;
        private DispatcherTimer _uiTimer;

        private bool _isBannerMode;
        private bool _isFullScreen;
        private Rect _restoreNormalBounds = new Rect(80, 60, 1280, 720);
        private bool _initialAutoWidthApplied;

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

        // Compact SecurePC Minimal Single-Row Banner controls
        private ContentControl _bannerShieldHost;
        private TextBlock _bannerActiveVal;
        private TextBlock _bannerOutBlockVal;
        private TextBlock _bannerInBlockVal;
        private Border _bannerNicSpeedPill;
        private TextBlock _bannerNicIpText;
        private TextBlock _bannerRxSpeedText;
        private TextBlock _bannerTxSpeedText;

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

        // View tabs + Card Deck + Quick Block + Live Filter
        private Button[] _tabButtons;
        private Grid _cardDeckHost;
        private Border _cardDeckFrontBorder;
        private Grid _otherPagesHost;
        private TextBox _quickBlockBox;
        private TextBox _searchBox;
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

        // Tab 5: Forensics (Movable, Expandable, Reboot-Persistent Card Workspace + Flow Graph)
        private ForensicsWorkspaceControl _forensicsWorkspace;

        // Footer bar
        private TextBlock _footerLeftText;
        private TextBlock _footerRightText;

        private double _savedExpandedWidth = 1380;
        private double _savedExpandedHeight = 840;
        private double _savedExpandedLeft;
        private double _savedExpandedTop;
        private bool _hasSavedExpandedPosition;
        private bool _wasFullScreenBeforeBanner;
        private bool _suppressSizeTracking;

        public MainWidgetWindow(string baseDir, bool startInBannerMode)
            : this(baseDir, startInBannerMode, false)
        {
        }

        public MainWidgetWindow(string baseDir, bool startInBannerMode, bool startHiddenInSystemTray)
        {
            _baseDir = baseDir;
            _isBannerMode = startInBannerMode;

            Title = "WinSecurePC Firewall Widget";
            WindowStyle = WindowStyle.None;
            AllowsTransparency = false;
            Background = WidgetTheme.BrushWindowBg;
            Topmost = _isBannerMode;
            ShowInTaskbar = !startHiddenInSystemTray;

            string icoPath = System.IO.Path.Combine(_baseDir, "assets", "winsecurepc.ico");
            if (File.Exists(icoPath))
            {
                try { Icon = new BitmapImage(new Uri(icoPath, UriKind.Absolute)); } catch { }
            }

            WindowChrome chrome = new WindowChrome
            {
                CaptionHeight = 0,
                CornerRadius = new CornerRadius(10),
                GlassFrameThickness = new Thickness(0),
                ResizeBorderThickness = new Thickness(6),
                UseAeroCaptionButtons = false
            };
            WindowChrome.SetWindowChrome(this, chrome);

            ConnectOrStartEngine();
            BuildUserInterface();
            InitSystemTray();
            ApplyWindowModeLayout(true, false);
            ApplySnapshotToUi();
            RefreshUiFromBackend();

            Loaded += delegate
            {
                if (!_isBannerMode && !_isFullScreen)
                {
                    AutoFitWindowWidthToDisplayedColumns(true);
                }
            };

            _uiTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher);
            _uiTimer.Interval = TimeSpan.FromMilliseconds(1500);
            _uiTimer.Tick += delegate { RefreshUiFromBackend(); };
            _uiTimer.Start();

            SizeChanged += delegate
            {
                if (!_suppressSizeTracking && !_isBannerMode && !_isFullScreen && WindowState == WindowState.Normal)
                {
                    if (Width >= 860) _savedExpandedWidth = Width;
                    if (Height >= 520) _savedExpandedHeight = Height;
                }
                RedrawAllSparklines();
            };

            LocationChanged += delegate
            {
                if (!_suppressSizeTracking && !_isBannerMode && !_isFullScreen && WindowState == WindowState.Normal && IsVisible)
                {
                    _savedExpandedLeft = Left;
                    _savedExpandedTop = Top;
                    _hasSavedExpandedPosition = true;
                }
            };

            Closing += OnWindowClosing;
        }

        private bool EnsureAdminAuthorizedInteractive(string actionDescription)
        {
            Window ownerWin = IsVisible && WindowState != WindowState.Minimized ? this : null;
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
                            if (!_initialAutoWidthApplied && !_isBannerMode && !_isFullScreen)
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
            _bannerRoot = BuildCompactBannerUi();
            _expandedRoot = BuildExpandedWidgetUi();

            master.Children.Add(_bannerRoot);
            master.Children.Add(_expandedRoot);
            _outerBorder.Child = master;
            Content = _outerBorder;
        }

        private Grid BuildCompactBannerUi()
        {
            Grid root = new Grid
            {
                Margin = new Thickness(10, 4, 8, 4),
                Background = Brushes.Transparent,
                VerticalAlignment = VerticalAlignment.Center
            };
            root.MouseLeftButtonDown += OnDragSurfaceMouseDown;

            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 0: Shield Logo (far left)
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 1: Active
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 2: OUT
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 3: IN
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) }); // 4: Interface (Local IP) + Speeds
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 5: Expand + X (far right)

            _bannerShieldHost = new ContentControl
            {
                Width = 22,
                Height = 22,
                Margin = new Thickness(0, 0, 10, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Content = TrayShieldIconRenderer.CreateVectorShieldGraphic(22, WidgetTheme.BrushEmerald)
            };
            Grid.SetColumn(_bannerShieldHost, 0);
            root.Children.Add(_bannerShieldHost);

            _bannerActiveVal = WidgetTheme.MakeSingleLineText("Active: 0", 11.5, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            _bannerActiveVal.Margin = new Thickness(0, 0, 10, 0);
            Grid.SetColumn(_bannerActiveVal, 1);
            root.Children.Add(_bannerActiveVal);

            _bannerOutBlockVal = WidgetTheme.MakeSingleLineText("OUT: 0", 11.5, FontWeights.Bold, WidgetTheme.BrushCrimson, WidgetTheme.FontMono);
            _bannerOutBlockVal.Margin = new Thickness(0, 0, 10, 0);
            Grid.SetColumn(_bannerOutBlockVal, 2);
            root.Children.Add(_bannerOutBlockVal);

            _bannerInBlockVal = WidgetTheme.MakeSingleLineText("IN: 0", 11.5, FontWeights.Bold, WidgetTheme.BrushAmber, WidgetTheme.FontMono);
            _bannerInBlockVal.Margin = new Thickness(0, 0, 11, 0);
            Grid.SetColumn(_bannerInBlockVal, 3);
            root.Children.Add(_bannerInBlockVal);

            Grid nicSpeedInner = new Grid { VerticalAlignment = VerticalAlignment.Center };
            nicSpeedInner.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            nicSpeedInner.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            nicSpeedInner.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _bannerNicIpText = WidgetTheme.MakeSingleLineText("NIC · —", 11.0, FontWeights.SemiBold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontMono);
            _bannerNicIpText.Margin = new Thickness(0, 0, 10, 0);
            Grid.SetColumn(_bannerNicIpText, 0);
            nicSpeedInner.Children.Add(_bannerNicIpText);

            _bannerRxSpeedText = WidgetTheme.MakeSingleLineText("↓ 0 B/s", 11.0, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            _bannerRxSpeedText.Margin = new Thickness(0, 0, 7, 0);
            Grid.SetColumn(_bannerRxSpeedText, 1);
            nicSpeedInner.Children.Add(_bannerRxSpeedText);

            _bannerTxSpeedText = WidgetTheme.MakeSingleLineText("↑ 0 B/s", 11.0, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            Grid.SetColumn(_bannerTxSpeedText, 2);
            nicSpeedInner.Children.Add(_bannerTxSpeedText);

            _bannerNicSpeedPill = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2, 8, 2),
                Margin = new Thickness(0, 0, 10, 0),
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Center,
                Child = nicSpeedInner
            };
            Grid.SetColumn(_bannerNicSpeedPill, 4);
            root.Children.Add(_bannerNicSpeedPill);

            StackPanel btnStrip = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };

            Button expandBtn = WidgetTheme.MakeTacticalButton("Expand", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(9, 2, 9, 2));
            expandBtn.MinHeight = 24;
            expandBtn.Margin = new Thickness(0, 0, 5, 0);
            expandBtn.ToolTip = "Restore previous window size";
            expandBtn.Click += delegate { ToggleBannerMode(false); };

            Button closeBannerBtn = WidgetTheme.MakeTacticalButton("X", WidgetTheme.BrushCrimson, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            closeBannerBtn.MinHeight = 24;
            closeBannerBtn.ToolTip = "Hide to System Tray";
            closeBannerBtn.Click += delegate { HideToSystemTray(); };

            btnStrip.Children.Add(expandBtn);
            btnStrip.Children.Add(closeBannerBtn);
            Grid.SetColumn(btnStrip, 5);
            root.Children.Add(btnStrip);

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
            TextBlock subVer = WidgetTheme.MakeSingleLineText(" v" + AppConstants.Version, 10.5, FontWeights.SemiBold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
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

            Button bannerBtn = WidgetTheme.MakeTacticalButton("Banner", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(9, 3, 9, 3));
            bannerBtn.Margin = new Thickness(0, 0, 5, 0);
            bannerBtn.ToolTip = "Switch to Always-on-Top compact banner docked at the bottom-right (draggable anywhere)";
            bannerBtn.Click += delegate { ToggleBannerMode(true); };

            Button minBtn = WidgetTheme.MakeTacticalButton("—", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(9, 3, 9, 3));
            minBtn.Margin = new Thickness(0, 0, 5, 0);
            minBtn.ToolTip = "Minimize window";
            minBtn.Click += delegate { MinimizeWindowToTaskbar(); };

            _expFullScreenBtn = WidgetTheme.MakeTacticalButton("□", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(9, 3, 9, 3));
            _expFullScreenBtn.Margin = new Thickness(0, 0, 5, 0);
            _expFullScreenBtn.ToolTip = "Full Screen";
            _expFullScreenBtn.Click += delegate { ToggleFullScreenMode(); };

            Button closeBtn = WidgetTheme.MakeTacticalButton("X", WidgetTheme.BrushCrimson, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(9, 3, 9, 3));
            closeBtn.ToolTip = "Close window to System Tray (right-click Tray Shield -> Exit to quit tray icon)";
            closeBtn.Click += delegate { HideToSystemTray(); };

            headerActions.Children.Add(bannerBtn);
            headerActions.Children.Add(minBtn);
            headerActions.Children.Add(_expFullScreenBtn);
            headerActions.Children.Add(closeBtn);
            Grid.SetColumn(headerActions, 4);
            headerGrid.Children.Add(headerActions);

            headerBorder.Child = headerGrid;
            Grid.SetRow(headerBorder, 0);
            root.Children.Add(headerBorder);

            // --- ROW 1: 6 PROPORTIONAL SECUREPC TELEMETRY CARDS ---
            Grid cardsGrid = new Grid { Margin = new Thickness(12, 10, 12, 6) };
            for (int c = 0; c < 6; c++)
            {
                cardsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            }

            cardsGrid.Children.Add(MakeMetricCard(0, "ALLOWED ACTIVE", "0", "0 tracked", WidgetTheme.BrushEmerald, 17.0, out _cardAllowedVal, out _cardAllowedSub, new Thickness(0, 0, 6, 0)));
            cardsGrid.Children.Add(MakeMetricCard(1, "OUTBOUND BLOCKS", "0", "Local blocks", WidgetTheme.BrushCrimson, 17.0, out _cardOutBlockVal, out _cardOutBlockSub, new Thickness(0, 0, 6, 0)));
            cardsGrid.Children.Add(MakeMetricCard(2, "INBOUND BLOCKS", "0", "Perimeter drops", WidgetTheme.BrushAmber, 17.0, out _cardInBlockVal, out _cardInBlockSub, new Thickness(0, 0, 6, 0)));
            cardsGrid.Children.Add(MakeMetricCard(3, "CN / RU / IR", "0·0·0", "CN/HK · RU/BY · IR", WidgetTheme.BrushTextPrimary, 15.0, out _cardPrimaryGeoVal, out _cardPrimaryGeoSub, new Thickness(0, 0, 6, 0)));
            cardsGrid.Children.Add(MakeMetricCard(4, "ME / APAC / TLD", "0·0·0", "Non-FVEY + Domain", WidgetTheme.BrushCyan, 15.0, out _cardRegionalGeoVal, out _cardRegionalGeoSub, new Thickness(0, 0, 6, 0)));

            Border sparkCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 7, 10, 7),
                MinHeight = 68
            };
            Grid sparkLayout = new Grid();
            sparkLayout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            sparkLayout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            TextBlock sparkHdr = WidgetTheme.MakeSingleLineText("LIVE ACTIVITY (60S)", 10.5, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            Grid.SetRow(sparkHdr, 0);
            sparkLayout.Children.Add(sparkHdr);

            _expSparkCanvas = new Canvas { MinHeight = 32, ClipToBounds = true, Margin = new Thickness(0, 4, 0, 0) };
            _expAllowLine = new Polyline { Stroke = WidgetTheme.BrushCyan, StrokeThickness = 1.8 };
            _expBlockLine = new Polyline { Stroke = WidgetTheme.BrushCrimson, StrokeThickness = 2.0 };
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

            // --- ROW 2: CARD-DECK TABS (Live Connections / Blocked / Logging) + POLICY / SYSTEM / FORENSICS / ABOUT + QUICK BLOCK + FILTER ---
            Grid navRow = new Grid { Margin = new Thickness(12, 4, 12, 0) };
            Panel.SetZIndex(navRow, 20);
            navRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            navRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            navRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(145) });

            ScrollViewer tabScroll = new ScrollViewer
            {
                HorizontalScrollBarVisibility = ScrollBarVisibility.Hidden,
                VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Margin = new Thickness(0, 0, 6, 0)
            };

            StackPanel tabStrip = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Bottom };
            string[] tabTitles = new string[]
            {
                "Live Connections",
                "Blocked",
                "Logging",
                "Region & FVEY Policy",
                "Allowlist & System",
                "Forensics",
                "About"
            };
            _tabButtons = new Button[tabTitles.Length];

            // First 3 pages ("Live Connections", "Blocked", "Logging") sit as connected folder tabs on top of the Card Deck
            StackPanel deckTabGroup = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Bottom };
            for (int i = 0; i <= 2; i++)
            {
                int capturedIdx = i;
                Button deckTb = WidgetTheme.MakeCardDeckTabButton(tabTitles[i], WidgetTheme.BrushTextSecondary, WidgetTheme.BrushHeaderBg, WidgetTheme.BrushBorder, new Thickness(10, 5, 10, 5));
                deckTb.Click += delegate { SelectTab(capturedIdx); };
                _tabButtons[i] = deckTb;
                deckTabGroup.Children.Add(deckTb);
            }
            tabStrip.Children.Add(deckTabGroup);

            // Subtle divider between the 3-tab Card Deck and Policy / Allowlist / Forensics / About tabs
            Border tabSep = new Border
            {
                Width = 1,
                Height = 18,
                Background = WidgetTheme.BrushBorder,
                Margin = new Thickness(8, 0, 10, 6),
                VerticalAlignment = VerticalAlignment.Bottom
            };
            tabStrip.Children.Add(tabSep);

            for (int i = 3; i < tabTitles.Length; i++)
            {
                int capturedIdx = i;
                Button tb = WidgetTheme.MakeTacticalButton(tabTitles[i], WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardBg, WidgetTheme.BrushBorder, new Thickness(9, 4, 9, 4));
                tb.Margin = new Thickness(0, 0, 5, 5);
                tb.Click += delegate { SelectTab(capturedIdx); };
                _tabButtons[i] = tb;
                tabStrip.Children.Add(tb);
            }
            tabScroll.Content = tabStrip;
            Grid.SetColumn(tabScroll, 0);
            navRow.Children.Add(tabScroll);

            // Quick Block entry bar: single IP, IP range, CIDR notation, or Domain
            Border quickBlockBorder = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(7, 2, 4, 2),
                Margin = new Thickness(4, 0, 6, 5),
                MinHeight = 28,
                VerticalAlignment = VerticalAlignment.Bottom
            };
            Grid qbGrid = new Grid();
            qbGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            qbGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(148) });
            qbGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock qbLbl = WidgetTheme.MakeSingleLineText("Quick Block: ", 11.2, FontWeights.SemiBold, WidgetTheme.BrushCrimson, WidgetTheme.FontUi);
            qbLbl.Cursor = Cursors.Hand;
            qbLbl.ToolTip = "Click to open the Quick Block window (Single IP, CIDR, IP Range, or Domain)";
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
                FontSize = 11.5,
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

            Button qbBtn = WidgetTheme.MakeTacticalButton("Block", WidgetTheme.BrushCrimson, WidgetTheme.BrushCrimsonDim, WidgetTheme.BrushCrimson, new Thickness(9, 2, 9, 2));
            qbBtn.MinHeight = 22;
            qbBtn.Margin = new Thickness(4, 0, 0, 0);
            qbBtn.Click += delegate { OnQuickBlockClicked(); };
            Grid.SetColumn(qbBtn, 2);
            qbGrid.Children.Add(qbBtn);

            quickBlockBorder.Child = qbGrid;
            Grid.SetColumn(quickBlockBorder, 1);
            navRow.Children.Add(quickBlockBorder);

            Border searchBorder = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(7, 3, 7, 3),
                Margin = new Thickness(0, 0, 0, 5),
                MinHeight = 28,
                VerticalAlignment = VerticalAlignment.Bottom
            };
            Grid searchGrid = new Grid();
            searchGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            searchGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            TextBlock searchLbl = WidgetTheme.MakeSingleLineText("Filter: ", 11.2, FontWeights.SemiBold, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            Grid.SetColumn(searchLbl, 0);
            searchGrid.Children.Add(searchLbl);

            _searchBox = new TextBox
            {
                Background = Brushes.Transparent,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(0),
                FontFamily = WidgetTheme.FontUi,
                FontSize = 12,
                VerticalContentAlignment = VerticalAlignment.Center
            };
            _searchBox.TextChanged += delegate { ApplyGridsFromSnapshot(); };
            Grid.SetColumn(_searchBox, 1);
            searchGrid.Children.Add(_searchBox);
            searchBorder.Child = searchGrid;
            Grid.SetColumn(searchBorder, 2);
            navRow.Children.Add(searchBorder);

            Grid.SetRow(navRow, 2);
            root.Children.Add(navRow);

            // --- ROW 3: MAIN CONTENT PANELS (3-Card Stacked Deck for Live/Blocked/Logging + Policy/System/Forensics/About) ---
            Grid contentHost = new Grid { Margin = new Thickness(12, 0, 12, 8) };
            _tabPanels = new Grid[]
            {
                BuildLiveConnectionsPanel(),
                BuildBlockedEventsPanel(),
                BuildLoggingPanel(),
                BuildRegionPolicyPanel(),
                BuildAllowlistSystemPanel(),
                BuildForensicsPanel(),
                BuildAboutPanel()
            };

            // Stacked 3-layer Card Deck container for "Live Connections", "Blocked", and "Logging"
            _cardDeckHost = new Grid();
            Border deckBackCard3 = new Border
            {
                Background = WidgetTheme.BrushWindowBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Margin = new Thickness(6, 6, 0, 0)
            };
            Border deckMidCard2 = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Margin = new Thickness(3, 3, 3, 3)
            };
            Grid deckInnerHost = new Grid();
            for (int i = 0; i <= 2; i++)
            {
                deckInnerHost.Children.Add(_tabPanels[i]);
            }
            _cardDeckFrontBorder = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(0, 8, 8, 8),
                Margin = new Thickness(0, 0, 6, 6),
                Padding = new Thickness(9, 9, 9, 8),
                Child = deckInnerHost
            };
            _cardDeckHost.Children.Add(deckBackCard3);
            _cardDeckHost.Children.Add(deckMidCard2);
            _cardDeckHost.Children.Add(_cardDeckFrontBorder);
            contentHost.Children.Add(_cardDeckHost);

            _otherPagesHost = new Grid { Margin = new Thickness(0, 3, 0, 0), Visibility = Visibility.Collapsed };
            for (int i = 3; i < _tabPanels.Length; i++)
            {
                _otherPagesHost.Children.Add(_tabPanels[i]);
            }
            contentHost.Children.Add(_otherPagesHost);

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

            _footerRightText = WidgetTheme.MakeSingleLineText("Offline GeoIP DB Ready", 11.2, FontWeights.SemiBold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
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

        private static void StabilizeGridColumnHighWaterWidths(DataGrid grid)
        {
            if (grid == null) return;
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
            if (_isBannerMode || _isFullScreen) return;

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
            return null;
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
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 7, 10, 7),
                Margin = margin,
                MinHeight = 68
            };

            StackPanel sp = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            sp.Children.Add(WidgetTheme.MakeSingleLineText(title, 10.2, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi));

            valBlock = WidgetTheme.MakeSingleLineText(initVal, valFontSize, FontWeights.Bold, valBrush, WidgetTheme.FontMono);
            valBlock.Margin = new Thickness(0, 2, 0, 2);
            sp.Children.Add(valBlock);

            subBlock = WidgetTheme.MakeSingleLineText(initSub, 10.2, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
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

            DataTemplate cellTemplate = new DataTemplate();
            cellTemplate.VisualTree = rowStack;

            return new DataGridTemplateColumn
            {
                Header = "Firewall",
                CellTemplate = cellTemplate,
                SortMemberPath = statusBindingPath,
                CanUserSort = true,
                Width = DataGridLength.Auto,
                MinWidth = onPauseBlock15m != null ? 210 : 112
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
            _liveGrid.Columns.Add(BuildFirewallActionColumn("Verdict", HandleConnectionFirewallToggle, null));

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
            };

            _liveGrid.ItemsSource = _liveRows;
            Grid.SetRow(_liveGrid, 0);
            panel.Children.Add(_liveGrid);

            StackPanel actionRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 7, 0, 0) };

            Button investigateBtn = WidgetTheme.MakeTacticalButton("Investigate", WidgetTheme.BrushAmber, WidgetTheme.BrushAmberDim, WidgetTheme.BrushAmber, new Thickness(12, 4, 12, 4));
            investigateBtn.Margin = new Thickness(0, 0, 8, 0);
            investigateBtn.ToolTip = "Run read-only forensic investigation on the selected process (PPID, PID, Service, Registry, Install Date/Time/Account & Execution History)";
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
                    SetFooterNotice("Select a connection row or choose a process on the Forensics page to investigate.");
                    return;
                }
                InvestigateProcessAndOpenForensics(sel.ProcessId, sel.ProcessDisplay, sel.ProcessPath);
            };

            Button copyBtn = WidgetTheme.MakeTacticalButton("Copy Flow & Cert", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 4, 10, 4));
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

            actionRow.Children.Add(investigateBtn);
            actionRow.Children.Add(copyBtn);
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
            _blockedGrid.Columns.Add(BuildFirewallActionColumn("Action", HandleConnectionFirewallToggle, HandlePauseBlocked15Minutes));

            _blockedGrid.ItemsSource = _blockedRows;
            Grid.SetRow(_blockedGrid, 0);
            panel.Children.Add(_blockedGrid);

            StackPanel actionRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 7, 0, 0) };

            Button allowProcPerm = WidgetTheme.MakeTacticalButton("Allow Process (Permanent)", WidgetTheme.BrushEmerald, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 4, 10, 4));
            allowProcPerm.Margin = new Thickness(0, 0, 8, 0);
            allowProcPerm.Click += delegate { AllowFromSelectedBlocked("Process", 0); };

            Button allowIpPerm = WidgetTheme.MakeTacticalButton("Allow IP (Permanent)", WidgetTheme.BrushCyan, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 4, 10, 4));
            allowIpPerm.Margin = new Thickness(0, 0, 8, 0);
            allowIpPerm.Click += delegate { AllowFromSelectedBlocked("Ip", 0); };

            Button allowDomPerm = WidgetTheme.MakeTacticalButton("Allow Domain (Permanent)", WidgetTheme.BrushCyan, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 4, 10, 4));
            allowDomPerm.Click += delegate { AllowFromSelectedBlocked("Domain", 0); };

            actionRow.Children.Add(allowProcPerm);
            actionRow.Children.Add(allowIpPerm);
            actionRow.Children.Add(allowDomPerm);
            Grid.SetRow(actionRow, 1);
            panel.Children.Add(actionRow);

            return panel;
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
            _logDstBox = MakeLogInputBox("", "Destination IP, CIDR (96.46.186.0/24), IP range, or IP:Port");
            Grid.SetColumn(_logDstBox, 7);
            fRow1.Children.Add(_logDstBox);

            AddInlineLabel(fRow1, 8, "DOMAIN:");
            _logDomainBox = MakeLogInputBox("", "Domain, hostname, or TLD (e.g. yahoo.com, .ru)");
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

            Grid.SetRow(_loggingGrid, 1);
            panel.Children.Add(_loggingGrid);

            // Row 2: Logging Summary + Export CSV + Admin-Protected Clear Logs
            Grid bottomRow = new Grid { Margin = new Thickness(0, 7, 0, 0) };
            bottomRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            bottomRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _loggingSummaryText = WidgetTheme.MakeSingleLineText("Ready — click Scan Logs or choose a History window.", 11.4, FontWeights.Normal, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            Grid.SetColumn(_loggingSummaryText, 0);
            bottomRow.Children.Add(_loggingSummaryText);

            StackPanel logBtns = new StackPanel { Orientation = Orientation.Horizontal };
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
            EventLogStore exporter = new EventLogStore(logsDir);
            string saved = exporter.ExportSnapshotCsv(_currentLogResults, null, null);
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

        private void RefreshForensicTargetCombo()
        {
            if (_forensicsWorkspace != null && _lastSnapshot != null)
            {
                _forensicsWorkspace.RefreshTargetCombo(_lastSnapshot);
            }
        }

        // --- TAB 6: ABOUT PAGE (Synchronized with https://crowinnovations.com/#about) ---
        private Grid BuildAboutPanel()
        {
            Grid host = new Grid();
            ScrollViewer sv = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
            };

            StackPanel root = new StackPanel { Margin = new Thickness(2, 2, 4, 4) };

            // 1. About Narrative Overview Card ("CROW Innovations in action:" from crowinnovations.com/#about)
            Border heroCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(22, 18, 22, 18),
                Margin = new Thickness(0, 0, 0, 12)
            };

            Grid heroGrid = new Grid();
            heroGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            heroGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            string crowLogoPath = System.IO.Path.Combine(_baseDir, "assets", "crow_logo.png");
            if (!File.Exists(crowLogoPath))
            {
                string altLogo = System.IO.Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "assets", "crow_logo.png");
                if (File.Exists(altLogo)) crowLogoPath = altLogo;
            }
            if (File.Exists(crowLogoPath))
            {
                try
                {
                    RadialGradientBrush logoGlowBg = new RadialGradientBrush(
                        Color.FromArgb(72, 56, 189, 248),
                        Color.FromArgb(18, 226, 232, 240));
                    logoGlowBg.RadiusX = 0.65;
                    logoGlowBg.RadiusY = 0.65;
                    logoGlowBg.Freeze();

                    Image logoImg = new Image
                    {
                        Source = new BitmapImage(new Uri(crowLogoPath, UriKind.Absolute)),
                        Height = 126,
                        Stretch = Stretch.Uniform,
                        HorizontalAlignment = HorizontalAlignment.Center,
                        VerticalAlignment = VerticalAlignment.Center
                    };
                    RenderOptions.SetBitmapScalingMode(logoImg, BitmapScalingMode.HighQuality);

                    Border logoFrame = new Border
                    {
                        Background = logoGlowBg,
                        BorderBrush = WidgetTheme.BrushBorderBright,
                        BorderThickness = new Thickness(1.2),
                        CornerRadius = new CornerRadius(10),
                        Padding = new Thickness(16, 12, 16, 12),
                        Margin = new Thickness(0, 0, 22, 0),
                        VerticalAlignment = VerticalAlignment.Center,
                        Cursor = Cursors.Hand,
                        ToolTip = "CROW Innovations — Cyber Research in Offensive Warfare (https://crowinnovations.com/#about)",
                        Child = logoImg
                    };
                    logoFrame.MouseLeftButtonUp += delegate { OpenExternalUrl("https://crowinnovations.com/#about"); };
                    Grid.SetColumn(logoFrame, 0);
                    heroGrid.Children.Add(logoFrame);
                }
                catch { }
            }

            StackPanel heroText = new StackPanel { VerticalAlignment = VerticalAlignment.Center };

            WrapPanel badgeRow = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 7) };
            badgeRow.Children.Add(MakeAboutPillBadge("CROW INNOVATIONS · CYBER RESEARCH IN OFFENSIVE WARFARE", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim));
            badgeRow.Children.Add(MakeAboutPillBadge("20+ YEARS EXPERIENCE", WidgetTheme.BrushCrimson, WidgetTheme.BrushCrimsonDim));
            badgeRow.Children.Add(MakeAboutPillBadge("APPLIED AI & CUSTOM TOOLS", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim));
            heroText.Children.Add(badgeRow);

            TextBlock heroTitle = new TextBlock
            {
                Text = "CROW Innovations in action:",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 18.0,
                FontWeight = FontWeights.Bold,
                Foreground = WidgetTheme.BrushTextPrimary,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 8)
            };
            heroText.Children.Add(heroTitle);

            TextBlock para1 = new TextBlock
            {
                Text = "Starting from a point of accepting that any system can be compromised, we assist in evaluating and implementing layers of trust zones, using the latest techniques to harden security postures, develop offensive tooling, and support high-consequence technical missions.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 12.5,
                Foreground = WidgetTheme.BrushTextPrimary,
                TextWrapping = TextWrapping.Wrap,
                LineHeight = 19.0,
                Margin = new Thickness(0, 0, 0, 6)
            };
            heroText.Children.Add(para1);

            TextBlock para2 = new TextBlock
            {
                Text = "Our team brings more than 20 years of experience in offensive cyber operations, exploitation analysis, penetration testing, and cyber forensics.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 12.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = WidgetTheme.BrushCyan,
                TextWrapping = TextWrapping.Wrap,
                LineHeight = 19.0,
                Margin = new Thickness(0, 0, 0, 6)
            };
            heroText.Children.Add(para2);

            TextBlock para3 = new TextBlock
            {
                Text = "Our core research includes autonomous AI agents, local model deployments, automated vulnerability triage, and connected system resilience.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 12.3,
                Foreground = WidgetTheme.BrushTextSecondary,
                TextWrapping = TextWrapping.Wrap,
                LineHeight = 18.5,
                Margin = new Thickness(0, 0, 0, 12)
            };
            heroText.Children.Add(para3);

            WrapPanel linkRow = new WrapPanel { Orientation = Orientation.Horizontal };
            Button aboutWebBtn = WidgetTheme.MakeTacticalButton("CROWINNOVATIONS.COM/#about ↗", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(12, 5, 12, 5));
            aboutWebBtn.Margin = new Thickness(0, 0, 8, 4);
            aboutWebBtn.Click += delegate { OpenExternalUrl("https://crowinnovations.com/#about"); };

            Button servicesBtn = WidgetTheme.MakeTacticalButton("Services & Capabilities ↗", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(12, 5, 12, 5));
            servicesBtn.Margin = new Thickness(0, 0, 8, 4);
            servicesBtn.Click += delegate { OpenExternalUrl("https://crowinnovations.com/services.html"); };

            Button toolsBtn = WidgetTheme.MakeTacticalButton("Tools & Utilities ↗", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(12, 5, 12, 5));
            toolsBtn.Margin = new Thickness(0, 0, 8, 4);
            toolsBtn.Click += delegate { OpenExternalUrl("https://crowinnovations.com/tools.html"); };

            Button researchBtn = WidgetTheme.MakeTacticalButton("Research & Agenda ↗", WidgetTheme.BrushCrimson, WidgetTheme.BrushCrimsonDim, WidgetTheme.BrushCrimson, new Thickness(12, 5, 12, 5));
            researchBtn.Margin = new Thickness(0, 0, 0, 4);
            researchBtn.Click += delegate { OpenExternalUrl("https://crowinnovations.com/research.html"); };

            linkRow.Children.Add(aboutWebBtn);
            linkRow.Children.Add(servicesBtn);
            linkRow.Children.Add(toolsBtn);
            linkRow.Children.Add(researchBtn);
            heroText.Children.Add(linkRow);

            Grid.SetColumn(heroText, 1);
            heroGrid.Children.Add(heroText);
            heroCard.Child = heroGrid;
            root.Children.Add(heroCard);

            // 2. Three Operational Pillars / Focus Areas (exact stat-cards from crowinnovations.com/#about)
            Grid pillars = new Grid { Margin = new Thickness(0, 0, 0, 12) };
            pillars.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            pillars.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            pillars.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            pillars.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            pillars.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            Border p1 = MakeAboutPillarCard(
                "🛡",
                WidgetTheme.BrushCrimson,
                WidgetTheme.BrushCrimsonDim,
                "20+ Years",
                "Offensive Cyber & Forensics Experience");
            Grid.SetColumn(p1, 0);
            pillars.Children.Add(p1);

            Border p2 = MakeAboutPillarCard(
                "⬡",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                "Applied AI",
                "Adversarial Testing & Local Model Workflows");
            Grid.SetColumn(p2, 2);
            pillars.Children.Add(p2);

            Border p3 = MakeAboutPillarCard(
                "⚙",
                WidgetTheme.BrushCrimson,
                WidgetTheme.BrushCrimsonDim,
                "Custom Tools",
                "Research & Mission Automation");
            Grid.SetColumn(p3, 4);
            pillars.Children.Add(p3);

            root.Children.Add(pillars);

            // 3. Advancing Capabilities, License & CROW Community Tools Standard Card
            Border missionCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(3, 1, 1, 1),
                CornerRadius = new CornerRadius(7),
                Padding = new Thickness(18, 14, 18, 14)
            };

            Grid missionGrid = new Grid();
            missionGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            missionGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel pStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 16, 0) };

            pStack.Children.Add(new TextBlock
            {
                Text = "Advancing Capabilities within the Cyber Domain & Applied AI",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 13.8,
                FontWeight = FontWeights.Bold,
                Foreground = WidgetTheme.BrushTextPrimary,
                Margin = new Thickness(0, 0, 0, 5)
            });

            pStack.Children.Add(new TextBlock
            {
                Text = "CROW Innovations advances Cyber Research in Offensive Warfare through adversary simulation, exploitation research, and applied artificial intelligence. We specialize in identifying exploitable vulnerabilities, evaluating emerging technologies, and translating empirical research into actionable security enhancements—including WinSecurePC v" + AppConstants.Version + " (100% local offline WFP GeoIP enforcement, Blue Team logging, and read-only endpoint forensics).",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 12.0,
                Foreground = WidgetTheme.BrushTextSecondary,
                TextWrapping = TextWrapping.Wrap,
                LineHeight = 18.0,
                Margin = new Thickness(0, 0, 0, 6)
            });

            pStack.Children.Add(new TextBlock
            {
                Text = "License: CROW INNOVATIONS Non-Commercial Software License (Free for personal, educational, research & internal defensive use; commercial use prohibited without prior written approval).",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.3,
                FontWeight = FontWeights.SemiBold,
                Foreground = WidgetTheme.BrushEmerald,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 6)
            });

            pStack.Children.Add(new TextBlock
            {
                Text = "© 2026 CROW Innovations. All rights reserved.   |   https://crowinnovations.com   |   contact@crowinnovations.com   |   security@crowinnovations.com",
                FontFamily = WidgetTheme.FontMono,
                FontSize = 10.9,
                Foreground = WidgetTheme.BrushTextMuted,
                TextWrapping = TextWrapping.Wrap
            });

            Grid.SetColumn(pStack, 0);
            missionGrid.Children.Add(pStack);

            string crowEmblemPath = System.IO.Path.Combine(_baseDir, "assets", "CROW_Logo-NoWords_Transparent_Glow-NoBackground.png");
            if (!File.Exists(crowEmblemPath)) crowEmblemPath = crowLogoPath;
            if (File.Exists(crowEmblemPath))
            {
                try
                {
                    StackPanel badgeCol = new StackPanel
                    {
                        HorizontalAlignment = HorizontalAlignment.Center,
                        VerticalAlignment = VerticalAlignment.Center
                    };
                    Image embImg = new Image
                    {
                        Source = new BitmapImage(new Uri(crowEmblemPath, UriKind.Absolute)),
                        Height = 56,
                        Stretch = Stretch.Uniform,
                        HorizontalAlignment = HorizontalAlignment.Center,
                        Margin = new Thickness(0, 0, 0, 7)
                    };
                    RenderOptions.SetBitmapScalingMode(embImg, BitmapScalingMode.HighQuality);
                    badgeCol.Children.Add(embImg);

                    Button portalBtn = WidgetTheme.MakeTacticalButton("CROW TOOLS ↗", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(10, 3, 10, 3));
                    portalBtn.MinHeight = 23;
                    portalBtn.Click += delegate { OpenExternalUrl("https://crowinnovations.com/tools.html"); };
                    badgeCol.Children.Add(portalBtn);

                    Border emblemBox = new Border
                    {
                        Background = WidgetTheme.BrushInputBg,
                        BorderBrush = WidgetTheme.BrushBorderBright,
                        BorderThickness = new Thickness(1),
                        CornerRadius = new CornerRadius(7),
                        Padding = new Thickness(14, 10, 14, 10),
                        VerticalAlignment = VerticalAlignment.Center,
                        Cursor = Cursors.Hand,
                        ToolTip = "Explore CROW Innovations Community Tools (https://crowinnovations.com/tools.html)",
                        Child = badgeCol
                    };
                    emblemBox.MouseLeftButtonUp += delegate { OpenExternalUrl("https://crowinnovations.com/tools.html"); };
                    Grid.SetColumn(emblemBox, 1);
                    missionGrid.Children.Add(emblemBox);
                }
                catch { }
            }

            missionCard.Child = missionGrid;
            root.Children.Add(missionCard);

            sv.Content = root;
            host.Children.Add(sv);
            return host;
        }

        private static Border MakeAboutPillBadge(string text, Brush fg, Brush bg)
        {
            return new Border
            {
                Background = bg,
                BorderBrush = fg,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(7, 2, 7, 2),
                Margin = new Thickness(0, 0, 6, 3),
                Child = WidgetTheme.MakeSingleLineText(text, 9.8, FontWeights.Bold, fg, WidgetTheme.FontMono)
            };
        }

        private static Border MakeAboutPillarCard(string iconGlyph, Brush accent, Brush accentDim, string statNumber, string statLabel)
        {
            Border card = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = accent,
                BorderThickness = new Thickness(1, 2.5, 1, 1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(16, 14, 16, 14)
            };
            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            Border iconBox = new Border
            {
                Width = 42,
                Height = 42,
                CornerRadius = new CornerRadius(8),
                Background = accentDim,
                BorderBrush = accent,
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 0, 14, 0),
                VerticalAlignment = VerticalAlignment.Center
            };
            TextBlock glyphTxt = WidgetTheme.MakeSingleLineText(iconGlyph, 18, FontWeights.Bold, accent, WidgetTheme.FontUi);
            glyphTxt.HorizontalAlignment = HorizontalAlignment.Center;
            glyphTxt.VerticalAlignment = VerticalAlignment.Center;
            iconBox.Child = glyphTxt;
            Grid.SetColumn(iconBox, 0);
            g.Children.Add(iconBox);

            StackPanel sp = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            sp.Children.Add(new TextBlock
            {
                Text = statNumber,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 18.0,
                FontWeight = FontWeights.Bold,
                Foreground = accent,
                TextWrapping = TextWrapping.NoWrap,
                Margin = new Thickness(0, 0, 0, 2)
            });
            sp.Children.Add(new TextBlock
            {
                Text = statLabel,
                FontFamily = WidgetTheme.FontUi,
                FontSize = 12.2,
                FontWeight = FontWeights.SemiBold,
                Foreground = WidgetTheme.BrushTextPrimary,
                TextWrapping = TextWrapping.Wrap,
                LineHeight = 16.5
            });
            Grid.SetColumn(sp, 1);
            g.Children.Add(sp);
            card.Child = g;
            return card;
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

        public void SelectTab(int index)
        {
            _activeTabIndex = index;
            bool inCardDeck = (index >= 0 && index <= 2);

            if (_cardDeckHost != null) _cardDeckHost.Visibility = inCardDeck ? Visibility.Visible : Visibility.Collapsed;
            if (_otherPagesHost != null) _otherPagesHost.Visibility = inCardDeck ? Visibility.Collapsed : Visibility.Visible;

            Brush[] deckAccents = new Brush[] { WidgetTheme.BrushCyan, WidgetTheme.BrushCrimson, WidgetTheme.BrushEmerald };
            if (inCardDeck && _cardDeckFrontBorder != null)
            {
                _cardDeckFrontBorder.BorderBrush = deckAccents[index];
                _cardDeckFrontBorder.CornerRadius = index == 0 ? new CornerRadius(0, 8, 8, 8) : new CornerRadius(8, 8, 8, 8);
            }

            for (int i = 0; i < _tabPanels.Length; i++)
            {
                bool active = i == index;
                _tabPanels[i].Visibility = active ? Visibility.Visible : Visibility.Collapsed;

                if (i <= 2)
                {
                    // Card-Deck Folder Tabs ("Live Connections", "Blocked", "Logging")
                    Brush acc = deckAccents[i];
                    _tabButtons[i].Background = active ? WidgetTheme.BrushCardBg : WidgetTheme.BrushHeaderBg;
                    _tabButtons[i].BorderBrush = active ? acc : WidgetTheme.BrushBorder;
                    _tabButtons[i].Foreground = active ? acc : WidgetTheme.BrushTextSecondary;
                    _tabButtons[i].BorderThickness = active ? new Thickness(1, 2.5, 1, 0) : new Thickness(1, 1, 1, 0);
                    _tabButtons[i].Margin = active ? new Thickness(0, 0, 2, -1) : new Thickness(0, 3, 2, 0);
                    Panel.SetZIndex(_tabButtons[i], active ? 10 : (3 - i));
                }
                else
                {
                    Brush tabAcc = i == 5 ? WidgetTheme.BrushAmber : WidgetTheme.BrushCyan;
                    Brush tabBg = i == 5 ? WidgetTheme.BrushAmberDim : WidgetTheme.BrushCyanDim;
                    _tabButtons[i].Background = active ? tabBg : WidgetTheme.BrushCardBg;
                    _tabButtons[i].BorderBrush = active ? tabAcc : WidgetTheme.BrushBorder;
                    _tabButtons[i].Foreground = active ? tabAcc : WidgetTheme.BrushTextSecondary;
                }
            }

            ApplyGridsFromSnapshot();
            if (index == 2 && !_loggingShowcaseLocked)
            {
                ExecuteLogScan();
            }
            else if (index == 5)
            {
                RefreshForensicTargetCombo();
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

        private void CaptureCurrentExpandedBoundsBeforeBanner()
        {
            if (_isBannerMode) return;
            _wasFullScreenBeforeBanner = _isFullScreen;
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

        public void ToggleBannerMode(bool bannerMode)
        {
            if (bannerMode)
            {
                CaptureCurrentExpandedBoundsBeforeBanner();
                if (_isFullScreen)
                {
                    _isFullScreen = false;
                    UpdateFullScreenButtonGlyph();
                }
                _isBannerMode = true;
                // Clicking "Banner" ALWAYS auto-aligns the small banner to the bottom-right of the screen!
                ApplyWindowModeLayout(false, true);
            }
            else
            {
                bool restoreFullScreen = _wasFullScreenBeforeBanner;
                _wasFullScreenBeforeBanner = false;
                _isBannerMode = false;
                ApplyWindowModeLayout(false, false);
                if (restoreFullScreen && !_isFullScreen)
                {
                    ToggleFullScreenMode();
                }
            }
        }

        public void ToggleFullScreenMode()
        {
            _suppressSizeTracking = true;
            try
            {
            if (_isBannerMode)
            {
                _isBannerMode = false;
                _expandedRoot.Visibility = Visibility.Visible;
                _bannerRoot.Visibility = Visibility.Collapsed;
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

        public void MinimizeWindowToTaskbar()
        {
            ShowInTaskbar = true;
            WindowState = WindowState.Minimized;
        }

        private void ApplyWindowModeLayout(bool initialPlacement, bool snapBannerBottomRight)
        {
            Rect work = GetCurrentMonitorWorkArea();
            _suppressSizeTracking = true;
            try
            {
                // ONLY Compact Banner mode stays Always-on-Top; Main App Display is NEVER Topmost so opened windows aren't hidden behind it!
                Topmost = _isBannerMode;

                if (_isBannerMode)
                {
                    _outerBorder.CornerRadius = new CornerRadius(8);
                    ResizeMode = ResizeMode.CanResize;
                    _expandedRoot.Visibility = Visibility.Collapsed;
                    _bannerRoot.Visibility = Visibility.Visible;
                    MinWidth = 480;
                    MinHeight = 38;
                    MaxHeight = 46;
                    Width = WidgetTheme.ClampSafe(650, MinWidth, work.Width - 20);
                    Height = 40;
                    if (initialPlacement || snapBannerBottomRight)
                    {
                        // Auto-align compact single-row banner to the bottom-right of the screen (draggable anywhere afterwards)
                        Left = WidgetTheme.ClampSafe(work.Right - Width - 16, work.Left + 8, work.Right - Width - 8);
                        Top = WidgetTheme.ClampSafe(work.Bottom - Height - 16, work.Top + 8, work.Bottom - Height - 8);
                    }
                    else
                    {
                        Left = WidgetTheme.ClampSafe(Left, work.Left + 8, work.Right - Width - 8);
                        Top = WidgetTheme.ClampSafe(Top, work.Top + 8, work.Bottom - Height - 8);
                    }
                }
                else
                {
                    double restoreW = _savedExpandedWidth;
                    double restoreH = _savedExpandedHeight;
                    _outerBorder.CornerRadius = new CornerRadius(10);
                    ResizeMode = ResizeMode.CanResize;
                    _bannerRoot.Visibility = Visibility.Collapsed;
                    _expandedRoot.Visibility = Visibility.Visible;
                    MaxHeight = double.PositiveInfinity;
                    double targetMinW = Math.Min(860, work.Width - 16);
                    double targetMinH = Math.Min(520, work.Height - 24);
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
            if (_trayHookRegistered) return;
            try
            {
                _wmTaskbarCreated = RegisterWindowMessage("TaskbarCreated");
                WindowInteropHelper helper = new WindowInteropHelper(this);
                IntPtr hwnd = helper.EnsureHandle();
                if (hwnd != IntPtr.Zero)
                {
                    HwndSource src = HwndSource.FromHwnd(hwnd);
                    if (src != null)
                    {
                        src.AddHook(WndProcTrayHook);
                        _trayHookRegistered = true;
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
            if (_trayIcon == null || _forceExit) return;
            try
            {
                _trayIcon.Visible = false;
                _trayIcon.Visible = true;
            }
            catch { }
        }

        private void InitSystemTray()
        {
            Forms.ContextMenuStrip menu = new Forms.ContextMenuStrip();
            _trayStatusMenuItem = new Forms.ToolStripMenuItem("WinSecurePC Service: Checking...")
            {
                Enabled = false
            };
            menu.Items.Add(_trayStatusMenuItem);
            menu.Items.Add("-");
            menu.Items.Add("Open Tactical Widget", null, delegate { Dispatcher.BeginInvoke(new Action(delegate { ShowWidgetWindow(false); })); });
            menu.Items.Add("Compact SecurePC Banner", null, delegate { Dispatcher.BeginInvoke(new Action(delegate { ShowWidgetWindow(true); })); });
            menu.Items.Add("Open Logging & History", null, delegate
            {
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    ShowWidgetWindow(false);
                    SelectTab(2);
                }));
            });
            menu.Items.Add("-");
            menu.Items.Add("Export CSV Log", null, delegate { Dispatcher.BeginInvoke(new Action(delegate { OnExportCsvClicked(null, null); })); });
            menu.Items.Add("-");
            menu.Items.Add("Exit Tray Icon (Admin)", null, delegate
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
                ContextMenuStrip = menu,
                Visible = true
            };

            _trayIcon.MouseClick += delegate(object sender, Forms.MouseEventArgs e)
            {
                if (e.Button == Forms.MouseButtons.Left)
                {
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (IsVisible && WindowState != WindowState.Minimized)
                        {
                            if ((DateTime.UtcNow - _lastTrayShowUtc).TotalMilliseconds > 400)
                            {
                                HideToSystemTray();
                            }
                        }
                        else
                        {
                            _lastTrayShowUtc = DateTime.UtcNow;
                            ShowWidgetWindow(_isBannerMode);
                        }
                    }));
                }
            };
            _trayIcon.DoubleClick += delegate
            {
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    _lastTrayShowUtc = DateTime.UtcNow;
                    ShowWidgetWindow(_isBannerMode);
                }));
            };

            SourceInitialized += delegate { EnsureMessageHwndForTray(); };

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

        public void HideToSystemTray()
        {
            ShowInTaskbar = false;
            Hide();
        }

        public void RestoreToTaskbarAndActivate()
        {
            ShowWidgetWindow(_isBannerMode);
        }

        private void ShowWidgetWindow(bool banner)
        {
            if (banner != _isBannerMode)
            {
                ToggleBannerMode(banner);
            }
            else
            {
                ApplyWindowModeLayout(false, banner);
            }
            ShowInTaskbar = true;
            Show();
            if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
            if (!banner && !_isFullScreen && !_hasSavedExpandedPosition)
            {
                AutoFitWindowWidthToDisplayedColumns(false);
            }
            Activate();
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
            _lastSnapshot = sample;
            ApplySnapshotToUi();
            AutoFitWindowWidthToDisplayedColumns(true);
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

            UpdateTrayVisual(shieldState);
            _bannerShieldHost.Content = TrayShieldIconRenderer.CreateVectorShieldGraphic(22, modeFg);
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

            _bannerActiveVal.Text = string.Format("Active: {0}", s.ActiveAllowedConnections);
            _bannerOutBlockVal.Text = string.Format("OUT: {0}", s.TotalBlockedOutbound);
            _bannerInBlockVal.Text = string.Format("IN: {0}", s.TotalBlockedInbound);
            _bannerNicIpText.Text = !string.IsNullOrEmpty(localIp)
                ? string.Format("{0} · {1}", nicName, localIp)
                : nicName;
            _bannerRxSpeedText.Text = rxTxt;
            _bannerTxSpeedText.Text = txTxt;
            if (_bannerNicSpeedPill != null)
            {
                _bannerNicSpeedPill.ToolTip = string.Format("Interface: {0}\nLocal IP: {1}\nTransfer Speeds: {2}  {3}",
                    nicName,
                    string.IsNullOrEmpty(localIp) ? "—" : localIp,
                    rxTxt,
                    txTxt);
            }

            _cardAllowedVal.Text = s.ActiveAllowedConnections.ToString("N0");
            _cardAllowedSub.Text = string.Format("{0:N0} sessions logged", s.TotalTrackedSession);

            _cardOutBlockVal.Text = s.TotalBlockedOutbound.ToString("N0");
            _cardOutBlockSub.Text = s.TotalBlockedOutbound > 0 ? "Outbound geo/TLD blocks!" : "Zero outbound leaks";

            _cardInBlockVal.Text = s.TotalBlockedInbound.ToString("N0");
            _cardInBlockSub.Text = "Inbound perimeter drops";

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
            _footerRightText.Text = string.Format("GeoIP {0} ({1} CC) · FVEY+US Terr. Tracked", s.GeoIpBuiltUtc, s.GeoIpCountriesCount);

            ApplyGridsFromSnapshot();
            RefreshForensicTargetCombo();
            RedrawAllSparklines();
        }

        private void ApplyGridsFromSnapshot()
        {
            if (_lastSnapshot == null) return;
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
                List<FirewallEventRecord> list = src;
                if (!string.IsNullOrEmpty(q))
                {
                    list = new List<FirewallEventRecord>();
                    for (int i = 0; i < src.Count; i++)
                    {
                        FirewallEventRecord b = src[i];
                        if (MatchesQuery(q, b.ProcessDisplay, b.SourceEndpoint, b.DestinationEndpoint, b.Domain, b.RemoteIp, b.CountryCode, b.CountryName, b.FirewallProfile, b.InterfaceName, b.Reason, b.Direction))
                            list.Add(b);
                    }
                }
                SyncBlockedEventsSmooth(list);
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
            int pxW = (int)Math.Max(320, Math.Round(ActualWidth));
            int pxH = (int)Math.Max(32, Math.Round(ActualHeight));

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

        private void CleanupResourcesOnExit()
        {
            if (_uiTimer != null) _uiTimer.Stop();
            if (_trayIcon != null)
            {
                try
                {
                    _trayIcon.Visible = false;
                    _trayIcon.Dispose();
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
