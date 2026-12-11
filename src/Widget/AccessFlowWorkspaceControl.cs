using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Threading;
using Microsoft.Win32;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    /// <summary>
    /// Interactive Access Logging & Multi-Viewpoint Topology Workspace (SecurePC v2.4 Issue #1.2.B parity):
    /// - Correlates live & historical Windows Logons, RDP (TCP/UDP 3389), OpenSSH (TCP/22), Physical/KVM Console,
    ///   and UAC/RunAs Privilege Elevations into an interactive 4-tier topology graph,
    /// - Instant viewpoint switcher: "⇄ Tiered Flow", "⇣ Waterfall", and "◎ Host Core Orbit" (with 16-iteration
    ///   radial overlap relaxation),
    /// - Glowing gold "+" / "+N" port re-expand badges, multi-select + Isolate + formation drag, "⧉ Full Screen"
    ///   pop-out window, and a scrollable content-fitted Analytics & Event Ledger dock.
    /// </summary>
    public sealed class AccessFlowWorkspaceControl : Grid
    {
        public const string ViewTieredFlow = "TieredFlow";
        public const string ViewWaterfall = "Waterfall";
        public const string ViewHostCoreOrbit = "HostCoreOrbit";

        private const double DefaultDockWidth = 415.0;
        private const double MinDockWidth = 285.0;
        private const double MagneticSnapPx = 8.0;

        private sealed class GridSortMemory
        {
            public string SortPath;
            public ListSortDirection Dir;
        }

        private sealed class PortPlusBadgeInfo
        {
            public Border Pill;
            public TextBlock Label;
            public bool HorizontalPort;
        }

        private readonly Window _ownerWindow;
        private readonly Action<string, string, string, bool> _requestTopologyQuery;
        private readonly Action<string> _setFooterNotice;
        private readonly Action<int, string, string> _investigateProcess;
        private readonly string _baseDir;
        private readonly string _layoutFilePath;

        // Toolbar Controls
        private readonly Dictionary<string, Button> _windowPresetBtns = new Dictionary<string, Button>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Button> _viewpointBtns = new Dictionary<string, Button>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Button> _dockSectionBtns = new Dictionary<string, Button>(StringComparer.OrdinalIgnoreCase);
        private TextBox _fromBox;
        private TextBox _toBox;
        private ComboBox _vectorFilterCombo;
        private string _activeVectorFilter = "ALL";
        private Button _toggleDockBtn;
        private string _activeWindowPreset = "7d";
        private string _activeViewpoint = ViewTieredFlow;
        private string _activeDockSection = "ALL";

        // Access Micro-KPI Value Labels
        private TextBlock _kpiLiveVal;
        private TextBlock _kpiAuthVal;
        private TextBlock _kpiSshVal;
        private TextBlock _kpiRdpVal;
        private TextBlock _kpiElevVal;
        private TextBlock _kpiFailVal;

        // Split Workspace
        private ColumnDefinition _mapColDef;
        private ColumnDefinition _splitterColDef;
        private ColumnDefinition _dockColDef;
        private GridSplitter _dockSplitter;
        private Border _dockHostBorder;
        private bool _isDockVisible = true;
        private double _savedDockWidth = DefaultDockWidth;

        // Flow Map Camera & Interactive State
        private MapViewportCamera _camera;
        private Button _zoomReadoutBtn;
        private Button _marqueeToggleBtn;
        private TextBlock _mapHeaderTitle;
        private TextBlock _mapSubtitleBadge;
        private Border _selectionBarBorder;
        private TextBlock _selectionCountText;
        private Button _isolateSelectionBtn;
        private Button _alignRowBtn;
        private Button _alignColBtn;

        private AccessLayoutConfigDto _persistedLayout = new AccessLayoutConfigDto();
        private AccessTopologyReport _currentReport;

        private readonly Dictionary<DataGrid, GridSortMemory> _sortMem = new Dictionary<DataGrid, GridSortMemory>();
        private readonly Dictionary<string, Rect> _liveNodeRects = new Dictionary<string, Rect>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Border> _liveNodeBoxes = new Dictionary<string, Border>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Brush> _liveNodeNormalBorders = new Dictionary<string, Brush>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, double> _liveNodeNormalThickness = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, TextBlock> _liveNodeCallouts = new Dictionary<string, TextBlock>(StringComparer.OrdinalIgnoreCase);
        private readonly List<Border> _livePulseBadges = new List<Border>();
        private readonly HashSet<string> _collapsedNodeIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _nodeParentMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, List<string>> _nodeChildrenMap = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, AccessGraphNode> _graphNodeLookup = new Dictionary<string, AccessGraphNode>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, PortPlusBadgeInfo> _portPlusBadges = new Dictionary<string, PortPlusBadgeInfo>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _selectedNodeIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private string _primarySelectedNodeId;
        private bool _isolateSelectedSubgraph;

        private readonly DispatcherTimer _livePulseTimer;
        private bool _pulseDimPhase;

        // Pop-out Secondary Monitor Window
        private LiveMapPopoutWindow _activePopoutWin;
        private Action _refreshPopoutCallback;
        private int _lastPopoutInteractiveNodeCount;

        public int PopoutInteractiveNodeCount
        {
            get { return _lastPopoutInteractiveNodeCount; }
        }

        // Right Analytics Dock Controls
        private Border _dockTimelineCard;
        private Border _dockSourcesCard;
        private Border _dockAccountsCard;
        private Border _dockLedgerCard;
        private Grid _ledgerTablesHost;
        private TextBlock _timelineGranularityBadge;
        private Button _timelineBackBtn;
        private Grid _timelineBarsGrid;
        private StackPanel _ipAttributionHost;
        private StackPanel _accountAttributionHost;
        private Button _tableModeIpBtn;
        private Button _tableModeLedgerBtn;
        private DataGrid _ipSummaryGrid;
        private DataGrid _eventLedgerGrid;
        private bool _showingLedgerTable;

        // Node Detail Popup Overlay
        private Grid _nodePopupOverlay;
        private Border _nodePopupCard;
        private Border _nodePopupHeaderBorder;
        private TextBlock _nodePopupCalloutText;
        private TextBlock _nodePopupTitleText;
        private TextBlock _nodePopupSubtitleText;
        private TextBox _nodePopupBodyBox;
        private Button _nodePopupCopyBtn;
        private AccessGraphNode _activePopupNode;

        // Vector Color Palette
        private static readonly SolidColorBrush BrushRdp = FrozenBrush(56, 189, 248);       // Cyan
        private static readonly SolidColorBrush BrushSsh = FrozenBrush(16, 185, 129);       // Emerald
        private static readonly SolidColorBrush BrushConsole = FrozenBrush(167, 139, 250);  // Violet
        private static readonly SolidColorBrush BrushAccount = FrozenBrush(245, 158, 11);   // Amber
        private static readonly SolidColorBrush BrushElevation = FrozenBrush(250, 204, 21); // Gold
        private static readonly SolidColorBrush BrushFailed = FrozenBrush(244, 63, 94);     // Crimson

        private static readonly SolidColorBrush BrushGoldSelect = FrozenBrush(250, 204, 21);
        private static readonly SolidColorBrush BrushGoldPortFill = FrozenBrush(66, 32, 6);
        private static readonly SolidColorBrush BrushGoldGlowRing = FrozenAlphaBrush(95, 250, 204, 21);

        public DataGrid PrimaryGrid
        {
            get { return _showingLedgerTable ? _eventLedgerGrid : _ipSummaryGrid; }
        }

        public string ActiveViewpoint
        {
            get { return _activeViewpoint; }
        }

        public AccessFlowWorkspaceControl(
            Window ownerWindow,
            string baseDir,
            Action<string, string, string, bool> requestTopologyQuery,
            Action<string> setFooterNotice,
            Action<int, string, string> investigateProcessCallback = null)
        {
            _ownerWindow = ownerWindow;
            _baseDir = string.IsNullOrEmpty(baseDir) ? AppDomain.CurrentDomain.BaseDirectory : baseDir;
            _requestTopologyQuery = requestTopologyQuery;
            _setFooterNotice = setFooterNotice;
            _investigateProcess = investigateProcessCallback;
            _layoutFilePath = System.IO.Path.Combine(_baseDir, "data", "access-flow-layout.json");

            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            _persistedLayout = AccessViewLayoutStore.Load(_layoutFilePath);
            if (!string.IsNullOrEmpty(_persistedLayout.ActiveViewpoint))
            {
                _activeViewpoint = NormalizeViewpointName(_persistedLayout.ActiveViewpoint);
            }
            if (_persistedLayout.DockWidth >= MinDockWidth && _persistedLayout.DockWidth <= 760.0)
            {
                _savedDockWidth = Math.Round(_persistedLayout.DockWidth);
            }

            BuildTopToolbar();
            BuildMicroKpiStrip();
            BuildSplitWorkspace();
            BuildNodeDetailPopupOverlay();

            if (!_persistedLayout.DockVisible)
            {
                SetRightDockVisible(false);
            }
            LoadCollapsedSetForActiveViewpoint();
            SyncPresetButtonsVisual();
            SyncViewpointButtonsVisual();

            _livePulseTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher);
            _livePulseTimer.Interval = TimeSpan.FromMilliseconds(540);
            _livePulseTimer.Tick += delegate
            {
                if (!IsVisible && _activePopoutWin == null) return;
                _pulseDimPhase = !_pulseDimPhase;
                double op = _pulseDimPhase ? 0.42 : 1.0;
                for (int i = 0; i < _livePulseBadges.Count; i++)
                {
                    if (_livePulseBadges[i] != null)
                    {
                        _livePulseBadges[i].Opacity = op;
                    }
                }
            };
            _livePulseTimer.Start();

            Focusable = true;
            PreviewKeyDown += OnWorkspacePreviewKeyDown;

            SizeChanged += delegate
            {
                if (_camera != null && _camera.AutoFit && IsVisible)
                {
                    _camera.FitToBounds(false);
                }
            };

            IsVisibleChanged += delegate
            {
                if (IsVisible && _camera != null && _camera.AutoFit)
                {
                    Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(delegate
                    {
                        if (_camera != null && _camera.AutoFit)
                        {
                            _camera.FitToBounds(false);
                        }
                    }));
                }
            };
        }

        private static string NormalizeViewpointName(string raw)
        {
            if (string.Equals(raw, ViewWaterfall, StringComparison.OrdinalIgnoreCase)) return ViewWaterfall;
            if (string.Equals(raw, ViewHostCoreOrbit, StringComparison.OrdinalIgnoreCase)) return ViewHostCoreOrbit;
            return ViewTieredFlow;
        }

        private void OnWorkspacePreviewKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Escape)
            {
                if (_nodePopupOverlay != null && _nodePopupOverlay.Visibility == Visibility.Visible)
                {
                    e.Handled = true;
                    CloseExpandedGraphNodePopup();
                    return;
                }
                if (_selectedNodeIds.Count > 0 || _isolateSelectedSubgraph)
                {
                    e.Handled = true;
                    ClearNodeSelection();
                    return;
                }
            }

            if (_nodePopupOverlay != null && _nodePopupOverlay.Visibility == Visibility.Visible)
            {
                return;
            }

            if (_camera != null && _camera.HandleShortcutKey(e))
            {
                return;
            }
        }

        public void PivotToProcessForensics(int callerPid, string callerProcessName, string callerProcessPath, string fallbackVectorHint)
        {
            if (_investigateProcess == null)
            {
                if (_setFooterNotice != null) _setFooterNotice("Traffic Analysis process investigation handler is not connected.");
                return;
            }

            int pid = callerPid;
            string procName = (callerProcessName ?? "").Trim();
            string procPath = (callerProcessPath ?? "").Trim();

            if (string.IsNullOrEmpty(procName) && !string.IsNullOrEmpty(procPath))
            {
                try { procName = System.IO.Path.GetFileName(procPath); } catch { }
            }

            if (pid <= 0 && string.IsNullOrEmpty(procName) && string.IsNullOrEmpty(procPath))
            {
                string hint = (fallbackVectorHint ?? "").ToUpperInvariant();
                if (hint.Contains("SSH"))
                {
                    procName = "sshd.exe";
                    procPath = @"C:\Windows\System32\OpenSSH\sshd.exe";
                }
                else if (hint.Contains("RDP") || hint.Contains("3389"))
                {
                    procName = "svchost.exe";
                    procPath = @"C:\Windows\System32\svchost.exe";
                }
                else if (hint.Contains("CONSOLE") || hint.Contains("KVM"))
                {
                    procName = "winlogon.exe";
                    procPath = @"C:\Windows\System32\winlogon.exe";
                }
                else
                {
                    procName = "lsass.exe";
                    procPath = @"C:\Windows\System32\lsass.exe";
                }
            }

            CloseExpandedGraphNodePopup();
            if (_activePopoutWin != null && _activePopoutWin.IsLoaded)
            {
                _activePopoutWin.CloseNodeInspectionModal();
            }
            _investigateProcess(pid, procName, procPath);
            if (_ownerWindow != null && _ownerWindow.IsVisible)
            {
                try { _ownerWindow.Activate(); } catch { }
            }
        }

        // =========================================================================
        // TOP TOOLBAR: TIME WINDOW PILLS + FROM/TO + VECTOR FILTER + SYNC + DOCK TOGGLE
        // =========================================================================
        private void BuildTopToolbar()
        {
            Border topBar = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(8, 4, 8, 4),
                Margin = new Thickness(0, 0, 0, 5)
            };

            Grid barGrid = new Grid();
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            // Left group: Time Window Quick Pills + From / To + Apply + Vector Filter
            StackPanel timeGroup = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };

            TextBlock lblWin = WidgetTheme.MakeSingleLineText("Window:", 10.6, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            lblWin.Margin = new Thickness(0, 0, 5, 0);
            timeGroup.Children.Add(lblWin);

            string[] presets = new string[] { "Today", "24h", "7d", "30d", "90d" };
            for (int i = 0; i < presets.Length; i++)
            {
                string capturedPreset = presets[i];
                Button pBtn = WidgetTheme.MakeTacticalButton(capturedPreset, WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
                pBtn.MinHeight = 23;
                pBtn.Margin = new Thickness(0, 0, 3, 0);
                pBtn.Click += delegate
                {
                    SelectWindowPreset(capturedPreset, true);
                };
                _windowPresetBtns[capturedPreset] = pBtn;
                timeGroup.Children.Add(pBtn);
            }

            TextBlock lblFrom = WidgetTheme.MakeSingleLineText("From:", 10.3, FontWeights.SemiBold, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            lblFrom.Margin = new Thickness(6, 0, 4, 0);
            timeGroup.Children.Add(lblFrom);

            _fromBox = MakeCompactTimeBox("Start date/time (e.g. yyyy-MM-dd HH:mm)");
            timeGroup.Children.Add(_fromBox);

            TextBlock lblTo = WidgetTheme.MakeSingleLineText("To:", 10.3, FontWeights.SemiBold, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            lblTo.Margin = new Thickness(5, 0, 4, 0);
            timeGroup.Children.Add(lblTo);

            _toBox = MakeCompactTimeBox("End date/time (e.g. yyyy-MM-dd HH:mm)");
            timeGroup.Children.Add(_toBox);

            Button applyRangeBtn = WidgetTheme.MakeTacticalButton("Apply", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(8, 2, 8, 2));
            applyRangeBtn.MinHeight = 23;
            applyRangeBtn.Margin = new Thickness(5, 0, 7, 0);
            applyRangeBtn.ToolTip = "Query access topology across custom From..To range";
            applyRangeBtn.Click += delegate
            {
                _activeWindowPreset = "Custom";
                SyncPresetButtonsVisual();
                RequestQueryNow(false);
            };
            timeGroup.Children.Add(applyRangeBtn);

            TextBlock lblVec = WidgetTheme.MakeSingleLineText("Vector:", 10.3, FontWeights.SemiBold, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            lblVec.Margin = new Thickness(2, 0, 4, 0);
            timeGroup.Children.Add(lblVec);

            _vectorFilterCombo = WidgetTheme.MakeDarkComboBox(false, "Filter topology cards & ledger rows by entry vector");
            _vectorFilterCombo.Width = 128;
            _vectorFilterCombo.MinHeight = 23;
            _vectorFilterCombo.Margin = new Thickness(0, 0, 4, 0);
            _vectorFilterCombo.Items.Add("All Access");
            _vectorFilterCombo.Items.Add("RDP (3389)");
            _vectorFilterCombo.Items.Add("OpenSSH (22)");
            _vectorFilterCombo.Items.Add("Console / Local");
            _vectorFilterCombo.Items.Add("Admin Elevation");
            _vectorFilterCombo.Items.Add("Failed / Denied");
            _vectorFilterCombo.SelectedIndex = 0;
            _vectorFilterCombo.SelectionChanged += delegate
            {
                int idx = _vectorFilterCombo.SelectedIndex;
                if (idx == 1) _activeVectorFilter = "RDP";
                else if (idx == 2) _activeVectorFilter = "SSH";
                else if (idx == 3) _activeVectorFilter = "CONSOLE";
                else if (idx == 4) _activeVectorFilter = "ELEVATION";
                else if (idx == 5) _activeVectorFilter = "FAILED";
                else _activeVectorFilter = "ALL";
                ApplyActiveVectorFilterToCurrentReport();
            };
            timeGroup.Children.Add(_vectorFilterCombo);

            Button resetFilterBtn = WidgetTheme.MakeTacticalButton("Reset Filter", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            resetFilterBtn.MinHeight = 23;
            resetFilterBtn.ToolTip = "Reset vector filter, unfolded cards, and time window";
            resetFilterBtn.Click += delegate
            {
                _vectorFilterCombo.SelectedIndex = 0;
                _activeVectorFilter = "ALL";
                ClearNodeSelection();
                ApplyActiveVectorFilterToCurrentReport();
            };
            timeGroup.Children.Add(resetFilterBtn);

            SetColumn(timeGroup, 0);
            barGrid.Children.Add(timeGroup);

            // Right group: Sync + Graphs Dock Toggle
            StackPanel rightGroup = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Center
            };

            Button syncBtn = WidgetTheme.MakeTacticalButton("↻ Sync", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(8, 2, 8, 2));
            syncBtn.MinHeight = 23;
            syncBtn.Margin = new Thickness(0, 0, 5, 0);
            syncBtn.ToolTip = "Force immediate Windows Event Log + Live WTS/Socket correlation now";
            syncBtn.Click += delegate
            {
                RequestQueryNow(true);
            };
            rightGroup.Children.Add(syncBtn);

            _toggleDockBtn = WidgetTheme.MakeTacticalButton("⇥ Graphs", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(8, 2, 8, 2));
            _toggleDockBtn.MinHeight = 23;
            _toggleDockBtn.ToolTip = "Show or hide the right-hand Timeline, Attribution & Event Ledger dock";
            _toggleDockBtn.Click += delegate { ToggleRightDock(); };
            rightGroup.Children.Add(_toggleDockBtn);

            SetColumn(rightGroup, 1);
            barGrid.Children.Add(rightGroup);

            topBar.Child = barGrid;
            SetRow(topBar, 0);
            Children.Add(topBar);
        }

        private void BuildMicroKpiStrip()
        {
            Grid strip = new Grid { Margin = new Thickness(0, 0, 0, 5) };
            for (int i = 0; i < 6; i++)
            {
                strip.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            }

            _kpiLiveVal = AddAccessMicroKpiCard(strip, 0, "LIVE SESSIONS NOW", "0", WidgetTheme.BrushEmerald, false);
            _kpiAuthVal = AddAccessMicroKpiCard(strip, 1, "AUTHENTICATED LOGONS", "0", WidgetTheme.BrushCyan, false);
            _kpiSshVal = AddAccessMicroKpiCard(strip, 2, "OPENSSH (TCP/22)", "0", BrushSsh, false);
            _kpiRdpVal = AddAccessMicroKpiCard(strip, 3, "REMOTE DESKTOP (3389)", "0", BrushRdp, false);
            _kpiElevVal = AddAccessMicroKpiCard(strip, 4, "ADMIN / RUNAS ELEVATIONS", "0", BrushElevation, false);
            _kpiFailVal = AddAccessMicroKpiCard(strip, 5, "FAILED / PRE-AUTH", "0", BrushFailed, true);

            SetRow(strip, 1);
            Children.Add(strip);
        }

        private static TextBlock AddAccessMicroKpiCard(Grid host, int col, string label, string val, Brush accent, bool isLast)
        {
            Border card = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(9, 4, 9, 4),
                Margin = new Thickness(0, 0, isLast ? 0 : 5, 0)
            };
            StackPanel sp = new StackPanel();
            sp.Children.Add(WidgetTheme.MakeSingleLineText(label, 8.8, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono));
            TextBlock tbVal = WidgetTheme.MakeSingleLineText(val, 14.5, FontWeights.Bold, accent, WidgetTheme.FontMono);
            tbVal.Margin = new Thickness(0, 1, 0, 0);
            sp.Children.Add(tbVal);
            card.Child = sp;
            SetColumn(card, col);
            host.Children.Add(card);
            return tbVal;
        }

        private void ApplyActiveVectorFilterToCurrentReport()
        {
            if (_currentReport == null) return;
            List<AccessIpSummaryRow> ips = _currentReport.IpSummaryRows ?? new List<AccessIpSummaryRow>();
            List<AccessLedgerEventRow> led = _currentReport.EventLedgerRows ?? new List<AccessLedgerEventRow>();

            if (string.Equals(_activeVectorFilter, "ALL", StringComparison.OrdinalIgnoreCase))
            {
                BindCardGrid(_ipSummaryGrid, ips);
                BindCardGrid(_eventLedgerGrid, led);
            }
            else
            {
                List<AccessIpSummaryRow> fIps = new List<AccessIpSummaryRow>();
                for (int i = 0; i < ips.Count; i++)
                {
                    AccessIpSummaryRow r = ips[i];
                    if (r == null) continue;
                    string vec = (r.VectorsSummary ?? "").ToUpperInvariant();
                    bool match =
                        (_activeVectorFilter == "RDP" && vec.Contains("RDP")) ||
                        (_activeVectorFilter == "SSH" && vec.Contains("SSH")) ||
                        (_activeVectorFilter == "CONSOLE" && (vec.Contains("CONSOLE") || vec.Contains("LOCAL"))) ||
                        (_activeVectorFilter == "ELEVATION" && r.ElevationCount > 0) ||
                        (_activeVectorFilter == "FAILED" && r.FailedCount > 0);
                    if (match) fIps.Add(r);
                }

                List<AccessLedgerEventRow> fLed = new List<AccessLedgerEventRow>();
                for (int i = 0; i < led.Count; i++)
                {
                    AccessLedgerEventRow r = led[i];
                    if (r == null) continue;
                    string vk = (r.VectorKind ?? "").ToUpperInvariant();
                    bool match =
                        (_activeVectorFilter == "RDP" && vk.Contains("RDP")) ||
                        (_activeVectorFilter == "SSH" && vk.Contains("SSH")) ||
                        (_activeVectorFilter == "CONSOLE" && (vk.Contains("CONSOLE") || vk.Contains("LOCAL"))) ||
                        (_activeVectorFilter == "ELEVATION" && vk.Contains("ELEV")) ||
                        (_activeVectorFilter == "FAILED" && (vk.Contains("FAIL") || (r.StatusBadge ?? "").IndexOf("DENIED", StringComparison.OrdinalIgnoreCase) >= 0));
                    if (match) fLed.Add(r);
                }

                BindCardGrid(_ipSummaryGrid, fIps);
                BindCardGrid(_eventLedgerGrid, fLed);
            }

            RenderAccessTopologyGraph(_currentReport);
        }

        private TextBox MakeCompactTimeBox(string tooltip)
        {
            TextBox tb = new TextBox
            {
                Width = 112,
                MinHeight = 24,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(5, 2, 5, 2),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 10.8,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = tooltip
            };
            tb.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Enter)
                {
                    e.Handled = true;
                    _activeWindowPreset = "Custom";
                    SyncPresetButtonsVisual();
                    RequestQueryNow(false);
                }
            };
            return tb;
        }

        private void AddViewpointButton(StackPanel host, string viewpointKey, string label, string tooltip)
        {
            Button btn = WidgetTheme.MakeTacticalButton(label, WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 3, 8, 3));
            btn.MinHeight = 24;
            btn.Margin = new Thickness(0, 0, 3, 0);
            btn.ToolTip = tooltip;
            btn.Click += delegate
            {
                SwitchViewpoint(viewpointKey);
            };
            _viewpointBtns[viewpointKey] = btn;
            host.Children.Add(btn);
        }

        public void SelectWindowPreset(string preset, bool triggerQuery)
        {
            _activeWindowPreset = string.IsNullOrEmpty(preset) ? "7d" : preset;
            if (_fromBox != null) _fromBox.Text = "";
            if (_toBox != null) _toBox.Text = "";
            SyncPresetButtonsVisual();
            if (_timelineBackBtn != null)
            {
                _timelineBackBtn.Visibility = Visibility.Collapsed;
            }
            if (triggerQuery)
            {
                RequestQueryNow(false);
            }
        }

        private void SyncPresetButtonsVisual()
        {
            foreach (KeyValuePair<string, Button> kv in _windowPresetBtns)
            {
                bool active = string.Equals(kv.Key, _activeWindowPreset, StringComparison.OrdinalIgnoreCase);
                string lbl = kv.Key;
                Button styled = active
                    ? WidgetTheme.MakeTacticalButton(lbl, WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(7, 3, 7, 3))
                    : WidgetTheme.MakeTacticalButton(lbl, WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 3, 7, 3));
                kv.Value.Template = styled.Template;
                kv.Value.Foreground = active ? WidgetTheme.BrushEmerald : WidgetTheme.BrushTextSecondary;
            }
        }

        public void ResetMapToDefault()
        {
            _activeViewpoint = ViewTieredFlow;
            if (_persistedLayout != null)
            {
                _persistedLayout.ActiveViewpoint = ViewTieredFlow;
                if (_persistedLayout.SavedCoords != null) _persistedLayout.SavedCoords.Clear();
                if (_persistedLayout.CollapsedNodes != null) _persistedLayout.CollapsedNodes.Clear();
                SavePersistedLayoutToDisk();
            }

            _collapsedNodeIds.Clear();
            ClearNodeSelection();

            if (_vectorFilterCombo != null && _vectorFilterCombo.SelectedIndex != 0)
            {
                _vectorFilterCombo.SelectedIndex = 0;
            }
            _activeVectorFilter = "ALL";
            SyncViewpointButtonsVisual();

            if (_camera != null)
            {
                if (_camera.MarqueeModeEnabled)
                {
                    _camera.MarqueeModeEnabled = false;
                    if (_marqueeToggleBtn != null)
                    {
                        Button normalStyle = WidgetTheme.MakeTacticalButton("⬚ Select", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
                        _marqueeToggleBtn.Template = normalStyle.Template;
                        _marqueeToggleBtn.Foreground = WidgetTheme.BrushTextSecondary;
                    }
                }
                _camera.AutoFit = true;
            }

            if (_currentReport != null)
            {
                ApplyActiveVectorFilterToCurrentReport();
                if (_camera != null) _camera.FitToBounds(true);
            }
            if (_refreshPopoutCallback != null)
            {
                _refreshPopoutCallback();
            }
            if (_setFooterNotice != null)
            {
                _setFooterNotice("Reset Access Logging map to default view (Tiered Flow, all cards expanded & auto-fitted).");
            }
        }

        public void SwitchViewpoint(string viewpointKey)
        {
            string norm = NormalizeViewpointName(viewpointKey);
            _activeViewpoint = norm;
            _persistedLayout.ActiveViewpoint = norm;
            SavePersistedLayoutToDisk();

            LoadCollapsedSetForActiveViewpoint();
            ClearNodeSelection();
            SyncViewpointButtonsVisual();

            if (_camera != null) _camera.AutoFit = true;
            if (_currentReport != null)
            {
                RenderAccessTopologyGraph(_currentReport);
                if (_camera != null) _camera.FitToBounds(true);
            }
            if (_refreshPopoutCallback != null)
            {
                _refreshPopoutCallback();
            }
        }

        private void SyncViewpointButtonsVisual()
        {
            foreach (KeyValuePair<string, Button> kv in _viewpointBtns)
            {
                bool active = string.Equals(kv.Key, _activeViewpoint, StringComparison.OrdinalIgnoreCase);
                string label = kv.Key == ViewWaterfall ? "⇣ Waterfall"
                    : (kv.Key == ViewHostCoreOrbit ? "◎ Host Core Orbit" : "⇄ Tiered Flow");
                Button styled = active
                    ? WidgetTheme.MakeTacticalButton(label, BrushGoldSelect, FrozenAlphaBrush(42, 250, 204, 21), BrushGoldSelect, new Thickness(8, 3, 8, 3))
                    : WidgetTheme.MakeTacticalButton(label, WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 3, 8, 3));
                kv.Value.Template = styled.Template;
                kv.Value.Foreground = active ? BrushGoldSelect : WidgetTheme.BrushTextSecondary;
            }
        }

        public void RequestQueryNow(bool forceSync)
        {
            if (_requestTopologyQuery == null) return;
            string fromTxt = _fromBox != null ? (_fromBox.Text ?? "").Trim() : "";
            string toTxt = _toBox != null ? (_toBox.Text ?? "").Trim() : "";
            _requestTopologyQuery(_activeWindowPreset, fromTxt, toTxt, forceSync);
        }

        // =========================================================================
        // SPLIT WORKSPACE: FULL-HEIGHT FLOW MAP (LEFT) + SPLITTER + ANALYTICS DOCK (RIGHT)
        // =========================================================================
        private void BuildSplitWorkspace()
        {
            Grid splitGrid = new Grid();
            _mapColDef = new ColumnDefinition
            {
                Width = new GridLength(1, GridUnitType.Star),
                MinWidth = 380.0
            };
            _splitterColDef = new ColumnDefinition
            {
                Width = GridLength.Auto
            };
            _dockColDef = new ColumnDefinition
            {
                Width = new GridLength(_savedDockWidth),
                MinWidth = MinDockWidth
            };

            splitGrid.ColumnDefinitions.Add(_mapColDef);
            splitGrid.ColumnDefinitions.Add(_splitterColDef);
            splitGrid.ColumnDefinitions.Add(_dockColDef);

            Border mapCard = BuildFullHeightTopologyMapCard();
            SetColumn(mapCard, 0);
            splitGrid.Children.Add(mapCard);

            _dockSplitter = BuildTacticalGridSplitter();
            _dockSplitter.DragCompleted += delegate
            {
                if (_isDockVisible && _dockColDef.ActualWidth >= MinDockWidth)
                {
                    _savedDockWidth = Math.Round(_dockColDef.ActualWidth);
                    _persistedLayout.DockWidth = _savedDockWidth;
                    SavePersistedLayoutToDisk();
                }
                if (_camera != null && _camera.AutoFit)
                {
                    _camera.FitToBounds(true);
                }
            };
            SetColumn(_dockSplitter, 1);
            splitGrid.Children.Add(_dockSplitter);

            _dockHostBorder = BuildRightAnalyticsDock();
            SetColumn(_dockHostBorder, 2);
            splitGrid.Children.Add(_dockHostBorder);

            SetRow(splitGrid, 2);
            Children.Add(splitGrid);
        }

        private static GridSplitter BuildTacticalGridSplitter()
        {
            GridSplitter gs = new GridSplitter
            {
                Width = 8,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Stretch,
                ShowsPreview = false,
                Background = Brushes.Transparent,
                Cursor = Cursors.SizeWE,
                ToolTip = "Drag left or right to resize the Access Flow Map vs. Analytics & Ledger Dock"
            };

            FrameworkElementFactory root = new FrameworkElementFactory(typeof(Grid));
            root.SetValue(Panel.BackgroundProperty, Brushes.Transparent);

            FrameworkElementFactory pill = new FrameworkElementFactory(typeof(Border));
            pill.Name = "GripBar";
            pill.SetValue(FrameworkElement.WidthProperty, 2.0);
            pill.SetValue(FrameworkElement.HeightProperty, 46.0);
            pill.SetValue(Border.CornerRadiusProperty, new CornerRadius(1));
            pill.SetValue(Border.BackgroundProperty, WidgetTheme.BrushBorderBright);
            pill.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            pill.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            root.AppendChild(pill);

            ControlTemplate tmpl = new ControlTemplate(typeof(GridSplitter));
            tmpl.VisualTree = root;

            Trigger hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hover.Setters.Add(new Setter(Border.BackgroundProperty, WidgetTheme.BrushCyan, "GripBar"));
            hover.Setters.Add(new Setter(FrameworkElement.HeightProperty, 72.0, "GripBar"));
            tmpl.Triggers.Add(hover);

            gs.Template = tmpl;
            return gs;
        }

        public void ToggleRightDock()
        {
            SetRightDockVisible(!_isDockVisible);
        }

        public void SetRightDockVisible(bool visible)
        {
            if (_isDockVisible == visible) return;
            if (visible)
            {
                _isDockVisible = true;
                double w = WidgetTheme.ClampSafe(_savedDockWidth, MinDockWidth, 740.0);
                _dockColDef.MinWidth = MinDockWidth;
                _dockColDef.Width = new GridLength(w);
                _dockSplitter.Visibility = Visibility.Visible;
                _dockHostBorder.Visibility = Visibility.Visible;

                Button onStyle = WidgetTheme.MakeTacticalButton("⇥ Graphs", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(8, 3, 8, 3));
                _toggleDockBtn.Template = onStyle.Template;
                _toggleDockBtn.Foreground = WidgetTheme.BrushCyan;
            }
            else
            {
                if (_dockColDef.ActualWidth >= MinDockWidth)
                {
                    _savedDockWidth = Math.Round(_dockColDef.ActualWidth);
                }
                _isDockVisible = false;
                _dockColDef.MinWidth = 0.0;
                _dockColDef.Width = new GridLength(0.0);
                _dockSplitter.Visibility = Visibility.Collapsed;
                _dockHostBorder.Visibility = Visibility.Collapsed;

                Button offStyle = WidgetTheme.MakeTacticalButton("⇤ Graphs", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 3, 8, 3));
                _toggleDockBtn.Template = offStyle.Template;
                _toggleDockBtn.Foreground = WidgetTheme.BrushTextSecondary;
            }

            _persistedLayout.DockVisible = _isDockVisible;
            _persistedLayout.DockWidth = _savedDockWidth;
            SavePersistedLayoutToDisk();

            Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(delegate
            {
                if (_camera != null && _camera.AutoFit)
                {
                    _camera.FitToBounds(true);
                }
            }));
        }

        private Border BuildFullHeightTopologyMapCard()
        {
            Border outer = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(7),
                ClipToBounds = true
            };

            Grid cardGrid = new Grid();
            cardGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            cardGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            cardGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            Border hdrBorder = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(3, 0, 0, 1),
                Padding = new Thickness(9, 4, 8, 4),
                MinHeight = 30
            };

            Grid hdrGrid = new Grid();
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel viewPills = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 8, 0)
            };
            AddViewpointButton(viewPills, ViewTieredFlow, "⇄ Tiered Flow", "4-column left-to-right causal flow (Sources -> Vectors -> Accounts -> Privilege Elevation)");
            AddViewpointButton(viewPills, ViewWaterfall, "⇣ Waterfall", "4-stage top-to-bottom escalation waterfall");
            AddViewpointButton(viewPills, ViewHostCoreOrbit, "◎ Host Core Orbit", "Concentric security perimeter orbit around elevated Host Core");
            SetColumn(viewPills, 0);
            hdrGrid.Children.Add(viewPills);

            _mapHeaderTitle = WidgetTheme.MakeSingleLineText(
                "HOST ACCESS & PRIVILEGE TOPOLOGY",
                10.2,
                FontWeights.Bold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            SetColumn(_mapHeaderTitle, 1);
            hdrGrid.Children.Add(_mapHeaderTitle);

            StackPanel camBar = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };

            _marqueeToggleBtn = WidgetTheme.MakeTacticalButton("⬚ Select", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            _marqueeToggleBtn.MinHeight = 22;
            _marqueeToggleBtn.Margin = new Thickness(0, 0, 4, 0);
            _marqueeToggleBtn.ToolTip = "Toggle marquee multi-card selection (or Shift + Left-Drag)";
            _marqueeToggleBtn.Click += delegate { ToggleMarqueeSelectMode(); };
            camBar.Children.Add(_marqueeToggleBtn);

            Button foldFailedBtn = WidgetTheme.MakeTacticalButton("Fold Failed", WidgetTheme.BrushCrimsonBright, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            foldFailedBtn.MinHeight = 22;
            foldFailedBtn.Margin = new Thickness(0, 0, 4, 0);
            foldFailedBtn.ToolTip = "Tuck all pre-auth / denied failure nodes so authenticated paths stand out cleanly";
            foldFailedBtn.Click += delegate
            {
                if (_currentReport == null || _currentReport.GraphNodes == null) return;
                int folded = 0;
                for (int i = 0; i < _currentReport.GraphNodes.Count; i++)
                {
                    AccessGraphNode fn = _currentReport.GraphNodes[i];
                    if (fn != null && fn.IsFailed && !string.IsNullOrEmpty(fn.Id))
                    {
                        if (_collapsedNodeIds.Add(fn.Id)) folded++;
                    }
                }
                if (folded > 0)
                {
                    PersistCollapsedSetForActiveViewpoint();
                    SyncCollapsedVisibility();
                    if (_camera != null && _camera.AutoFit) _camera.FitToBounds(true);
                }
            };
            camBar.Children.Add(foldFailedBtn);

            Button expandAllBtn = WidgetTheme.MakeTacticalButton("Expand All", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            expandAllBtn.MinHeight = 22;
            expandAllBtn.Margin = new Thickness(0, 0, 4, 0);
            expandAllBtn.ToolTip = "Expand all tucked cards in active viewpoint";
            expandAllBtn.Click += delegate
            {
                if (_collapsedNodeIds.Count > 0)
                {
                    _collapsedNodeIds.Clear();
                    PersistCollapsedSetForActiveViewpoint();
                    SyncCollapsedVisibility();
                    if (_camera != null && _camera.AutoFit) _camera.FitToBounds(true);
                }
            };
            camBar.Children.Add(expandAllBtn);

            Button resetDefaultBtn = WidgetTheme.MakeTacticalButton("↺ Reset Default", WidgetTheme.BrushAmberBright, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            resetDefaultBtn.MinHeight = 22;
            resetDefaultBtn.Margin = new Thickness(0, 0, 4, 0);
            resetDefaultBtn.ToolTip = "Reset Access Topology map to default Tiered Flow view, expand all folded cards, and clear custom dragged positions";
            resetDefaultBtn.Click += delegate { ResetMapToDefault(); };
            camBar.Children.Add(resetDefaultBtn);

            Button fitBtn = WidgetTheme.MakeTacticalButton("Fit", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(8, 2, 8, 2));
            fitBtn.MinHeight = 22;
            fitBtn.Margin = new Thickness(0, 0, 4, 0);
            fitBtn.ToolTip = "Smoothly fit and center all visible topology cards (F)";
            fitBtn.Click += delegate { _camera.FitToBounds(true); };
            camBar.Children.Add(fitBtn);

            Button zoomOutBtn = WidgetTheme.MakeTacticalButton("−", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            zoomOutBtn.MinHeight = 22;
            zoomOutBtn.Margin = new Thickness(0, 0, 3, 0);
            zoomOutBtn.Click += delegate { _camera.StepZoomPercent(-10, true); };
            camBar.Children.Add(zoomOutBtn);

            _zoomReadoutBtn = WidgetTheme.MakeTacticalButton("100%", WidgetTheme.BrushCyan, WidgetTheme.BrushInputBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            _zoomReadoutBtn.MinHeight = 22;
            _zoomReadoutBtn.Margin = new Thickness(0, 0, 3, 0);
            _zoomReadoutBtn.Click += delegate { _camera.ResetZoomTo100(true); };
            camBar.Children.Add(_zoomReadoutBtn);

            Button zoomInBtn = WidgetTheme.MakeTacticalButton("+", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            zoomInBtn.MinHeight = 22;
            zoomInBtn.Margin = new Thickness(0, 0, 4, 0);
            zoomInBtn.Click += delegate { _camera.StepZoomPercent(10, true); };
            camBar.Children.Add(zoomInBtn);

            Button savePhotoBtn = WidgetTheme.MakeTacticalButton("Save Photo", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            savePhotoBtn.MinHeight = 22;
            savePhotoBtn.Margin = new Thickness(0, 0, 4, 0);
            savePhotoBtn.Click += delegate { SaveDisplayedTopologyPhotoInteractive(); };
            camBar.Children.Add(savePhotoBtn);

            Button popoutBtn = WidgetTheme.MakeTacticalButton("⧉ Full Screen", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(8, 2, 8, 2));
            popoutBtn.MinHeight = 22;
            popoutBtn.ToolTip = "Open a live-updating secondary-monitor Access Topology window";
            popoutBtn.Click += delegate { OpenPopoutMapWindow(); };
            camBar.Children.Add(popoutBtn);

            SetColumn(camBar, 2);
            hdrGrid.Children.Add(camBar);
            hdrBorder.Child = hdrGrid;
            SetRow(hdrBorder, 0);
            cardGrid.Children.Add(hdrBorder);

            _camera = new MapViewportCamera(
                ComputeVisibleWorldBounds,
                OnMarqueeSelectionCompleted,
                OnEmptyCanvasClicked,
                delegate { _camera.FitToBounds(true); });
            _camera.BindZoomReadoutButton(_zoomReadoutBtn);

            Grid stageContainer = new Grid();
            stageContainer.Children.Add(_camera.ViewportHost);

            _selectionBarBorder = BuildContextualSelectionBar();
            stageContainer.Children.Add(_selectionBarBorder);

            SetRow(stageContainer, 1);
            cardGrid.Children.Add(stageContainer);

            // Explicit Color Swatch Legend Footer
            Border legendStrip = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(9, 4, 9, 4)
            };
            Grid legGrid = new Grid();
            legGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            legGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            WrapPanel swatches = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
            swatches.Children.Add(MakeLegendSwatch(Color.FromRgb(56, 189, 248), "RDP (3389)"));
            swatches.Children.Add(MakeLegendSwatch(Color.FromRgb(16, 185, 129), "OpenSSH (22)"));
            swatches.Children.Add(MakeLegendSwatch(Color.FromRgb(167, 139, 250), "Physical / KVM Console"));
            swatches.Children.Add(MakeLegendSwatch(Color.FromRgb(245, 158, 11), "Windows Account"));
            swatches.Children.Add(MakeLegendSwatch(Color.FromRgb(250, 204, 21), "Admin / Token Elevation"));
            swatches.Children.Add(MakeLegendSwatch(Color.FromRgb(244, 63, 94), "Failed / Pre-Auth"));
            SetColumn(swatches, 0);
            legGrid.Children.Add(swatches);

            _mapSubtitleBadge = WidgetTheme.MakeSingleLineText(
                "● LIVE sessions pulse emerald · [−] tucks into [+] port · Drag saves per viewpoint",
                9.8,
                FontWeights.Normal,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontMono);
            _mapSubtitleBadge.HorizontalAlignment = HorizontalAlignment.Right;
            _mapSubtitleBadge.Margin = new Thickness(8, 0, 0, 0);
            SetColumn(_mapSubtitleBadge, 1);
            legGrid.Children.Add(_mapSubtitleBadge);

            legendStrip.Child = legGrid;
            SetRow(legendStrip, 2);
            cardGrid.Children.Add(legendStrip);

            outer.Child = cardGrid;
            return outer;
        }

        private Border BuildContextualSelectionBar()
        {
            Border bar = new Border
            {
                Background = FrozenAlphaBrush(236, 11, 17, 27),
                BorderBrush = BrushGoldSelect,
                BorderThickness = new Thickness(1.4),
                CornerRadius = new CornerRadius(7),
                Padding = new Thickness(8, 4, 8, 4),
                Margin = new Thickness(0, 8, 0, 0),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Top,
                Visibility = Visibility.Collapsed
            };
            Panel.SetZIndex(bar, 140);

            StackPanel row = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            _selectionCountText = WidgetTheme.MakeSingleLineText("1 selected", 10.6, FontWeights.Bold, BrushGoldSelect, WidgetTheme.FontMono);
            _selectionCountText.Margin = new Thickness(2, 0, 8, 0);
            row.Children.Add(_selectionCountText);

            _isolateSelectionBtn = WidgetTheme.MakeTacticalButton("Isolate", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(7, 2, 7, 2));
            _isolateSelectionBtn.MinHeight = 22;
            _isolateSelectionBtn.Margin = new Thickness(0, 0, 4, 0);
            _isolateSelectionBtn.Click += delegate
            {
                _isolateSelectedSubgraph = !_isolateSelectedSubgraph;
                UpdateSelectionVisuals();
            };
            row.Children.Add(_isolateSelectionBtn);

            Button analyzeSelBtn = WidgetTheme.MakeTacticalButton("Analyze Process", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(7, 2, 7, 2));
            analyzeSelBtn.MinHeight = 22;
            analyzeSelBtn.Margin = new Thickness(0, 0, 4, 0);
            analyzeSelBtn.ToolTip = "Launch full Traffic Analysis forensic breakdown of the process, service, registry & binary involved";
            analyzeSelBtn.Click += delegate
            {
                string id = _primarySelectedNodeId;
                if (string.IsNullOrEmpty(id))
                {
                    foreach (string s in _selectedNodeIds) { id = s; break; }
                }
                AccessGraphNode n;
                if (!string.IsNullOrEmpty(id) && _graphNodeLookup.TryGetValue(id, out n))
                {
                    PivotToProcessForensics(n.CallerPid, n.CallerProcessName, n.CallerProcessPath, n.Kind);
                }
            };
            row.Children.Add(analyzeSelBtn);

            Button inspectBtn = WidgetTheme.MakeTacticalButton("Inspect", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(7, 2, 7, 2));
            inspectBtn.MinHeight = 22;
            inspectBtn.Margin = new Thickness(0, 0, 4, 0);
            inspectBtn.Click += delegate { InspectPrimarySelectedNode(); };
            row.Children.Add(inspectBtn);

            _alignRowBtn = WidgetTheme.MakeTacticalButton("Align Row", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            _alignRowBtn.MinHeight = 22;
            _alignRowBtn.Margin = new Thickness(0, 0, 4, 0);
            _alignRowBtn.Click += delegate { AlignSelectedNodesRow(); };
            row.Children.Add(_alignRowBtn);

            _alignColBtn = WidgetTheme.MakeTacticalButton("Align Col", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            _alignColBtn.MinHeight = 22;
            _alignColBtn.Margin = new Thickness(0, 0, 4, 0);
            _alignColBtn.Click += delegate { AlignSelectedNodesColumn(); };
            row.Children.Add(_alignColBtn);

            Button collapseBtn = WidgetTheme.MakeTacticalButton("Collapse", WidgetTheme.BrushAmberBright, WidgetTheme.BrushAmberDim, WidgetTheme.BrushAmber, new Thickness(7, 2, 7, 2));
            collapseBtn.MinHeight = 22;
            collapseBtn.Margin = new Thickness(0, 0, 4, 0);
            collapseBtn.Click += delegate { CollapseSelectedNodes(); };
            row.Children.Add(collapseBtn);

            Button clearBtn = WidgetTheme.MakeTacticalButton("✕", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(6, 2, 6, 2));
            clearBtn.MinHeight = 22;
            clearBtn.Click += delegate { ClearNodeSelection(); };
            row.Children.Add(clearBtn);

            bar.Child = row;
            return bar;
        }

        // =========================================================================
        // RIGHT COLUMN: CONTENT-FITTED TIMELINE, ATTRIBUTION MATRICES & LEDGER DOCK
        // =========================================================================
        private Border BuildRightAnalyticsDock()
        {
            Border dockOuter = new Border { Background = Brushes.Transparent };
            Grid dockGrid = new Grid();
            dockGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            dockGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            // Quick Section Filter Bar (SecurePC v2.4.3 parity)
            Border secBar = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(6, 3, 6, 3),
                Margin = new Thickness(0, 0, 3, 6)
            };
            StackPanel secPills = new StackPanel { Orientation = Orientation.Horizontal };
            AddDockSectionPill(secPills, "ALL", "All (Scroll)");
            AddDockSectionPill(secPills, "TIMELINE", "Timeline");
            AddDockSectionPill(secPills, "SOURCES", "Sources");
            AddDockSectionPill(secPills, "ACCOUNTS", "Accounts");
            AddDockSectionPill(secPills, "LEDGER", "Ledger");
            secBar.Child = secPills;
            SetRow(secBar, 0);
            dockGrid.Children.Add(secBar);

            ScrollViewer sv = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Padding = new Thickness(0, 0, 3, 0)
            };

            StackPanel stack = new StackPanel { Orientation = Orientation.Vertical };

            // 1. Stacked Access Timeline Card
            _dockTimelineCard = BuildTimelineCard();
            stack.Children.Add(_dockTimelineCard);

            // 2. Source IP Attribution Matrix Card
            _dockSourcesCard = WrapDockCard(
                "SOURCE IP & CONSOLE ATTRIBUTION MATRIX",
                WidgetTheme.BrushCyan,
                BuildIpAttributionBody());
            stack.Children.Add(_dockSourcesCard);

            // 3. Account & Privilege Attribution Card
            _dockAccountsCard = WrapDockCard(
                "ACCOUNT & PRIVILEGE ATTRIBUTION",
                WidgetTheme.BrushAmber,
                BuildAccountAttributionBody());
            stack.Children.Add(_dockAccountsCard);

            // 4. Toggleable IP Summary / Event Ledger Card
            _dockLedgerCard = BuildToggleableLedgerTableCard();
            stack.Children.Add(_dockLedgerCard);

            sv.Content = stack;
            SetRow(sv, 1);
            dockGrid.Children.Add(sv);
            dockOuter.Child = dockGrid;
            SyncDockSectionButtonsVisual();
            return dockOuter;
        }

        private void AddDockSectionPill(StackPanel host, string key, string label)
        {
            Button btn = WidgetTheme.MakeTacticalButton(label, WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            btn.MinHeight = 21;
            btn.Margin = new Thickness(0, 0, 3, 0);
            btn.Click += delegate
            {
                _activeDockSection = key;
                bool all = string.Equals(key, "ALL", StringComparison.OrdinalIgnoreCase);
                if (_dockTimelineCard != null) _dockTimelineCard.Visibility = (all || key == "TIMELINE") ? Visibility.Visible : Visibility.Collapsed;
                if (_dockSourcesCard != null) _dockSourcesCard.Visibility = (all || key == "SOURCES") ? Visibility.Visible : Visibility.Collapsed;
                if (_dockAccountsCard != null) _dockAccountsCard.Visibility = (all || key == "ACCOUNTS") ? Visibility.Visible : Visibility.Collapsed;
                if (_dockLedgerCard != null) _dockLedgerCard.Visibility = (all || key == "LEDGER") ? Visibility.Visible : Visibility.Collapsed;
                if (_ledgerTablesHost != null)
                {
                    _ledgerTablesHost.MaxHeight = (key == "LEDGER") ? 640.0 : 255.0;
                    _ipSummaryGrid.MaxHeight = _ledgerTablesHost.MaxHeight;
                    _eventLedgerGrid.MaxHeight = _ledgerTablesHost.MaxHeight;
                }
                SyncDockSectionButtonsVisual();
            };
            _dockSectionBtns[key] = btn;
            host.Children.Add(btn);
        }

        private void SyncDockSectionButtonsVisual()
        {
            foreach (KeyValuePair<string, Button> kv in _dockSectionBtns)
            {
                bool active = string.Equals(kv.Key, _activeDockSection, StringComparison.OrdinalIgnoreCase);
                string label = kv.Key == "ALL" ? "All (Scroll)"
                    : (kv.Key == "TIMELINE" ? "Timeline"
                    : (kv.Key == "SOURCES" ? "Sources"
                    : (kv.Key == "ACCOUNTS" ? "Accounts" : "Ledger")));
                Button styled = active
                    ? WidgetTheme.MakeTacticalButton(label, WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(7, 2, 7, 2))
                    : WidgetTheme.MakeTacticalButton(label, WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
                kv.Value.Template = styled.Template;
                kv.Value.Foreground = active ? WidgetTheme.BrushEmerald : WidgetTheme.BrushTextSecondary;
            }
        }

        private Border BuildTimelineCard()
        {
            Border card = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(7),
                Margin = new Thickness(0, 0, 0, 8),
                ClipToBounds = true
            };

            StackPanel sp = new StackPanel();

            Border hdr = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushEmerald,
                BorderThickness = new Thickness(3, 0, 0, 1),
                Padding = new Thickness(9, 4, 8, 4),
                MinHeight = 27
            };
            Grid hdrGrid = new Grid();
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock title = WidgetTheme.MakeSingleLineText("STACKED ACCESS TIMELINE", 10.3, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            SetColumn(title, 0);
            hdrGrid.Children.Add(title);

            _timelineBackBtn = WidgetTheme.MakeTacticalButton("← Back to 7d", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(7, 1, 7, 1));
            _timelineBackBtn.MinHeight = 20;
            _timelineBackBtn.Visibility = Visibility.Collapsed;
            _timelineBackBtn.Click += delegate
            {
                SelectWindowPreset("7d", true);
            };
            SetColumn(_timelineBackBtn, 1);
            hdrGrid.Children.Add(_timelineBackBtn);
            hdr.Child = hdrGrid;
            sp.Children.Add(hdr);

            StackPanel body = new StackPanel { Margin = new Thickness(10, 6, 10, 8), MaxHeight = 154 };

            WrapPanel legend = new WrapPanel { Margin = new Thickness(0, 0, 0, 4) };
            legend.Children.Add(MakeLegendSwatch(Color.FromRgb(56, 189, 248), "RDP"));
            legend.Children.Add(MakeLegendSwatch(Color.FromRgb(16, 185, 129), "SSH"));
            legend.Children.Add(MakeLegendSwatch(Color.FromRgb(167, 139, 250), "Console"));
            legend.Children.Add(MakeLegendSwatch(Color.FromRgb(250, 204, 21), "Elevation"));
            legend.Children.Add(MakeLegendSwatch(Color.FromRgb(244, 63, 94), "Failed"));
            body.Children.Add(legend);

            _timelineGranularityBadge = WidgetTheme.MakeSingleLineText(
                "Daily buckets — click any day bar to zoom into 24-hour breakdown",
                9.8,
                FontWeights.Normal,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontUi);
            _timelineGranularityBadge.Margin = new Thickness(0, 0, 0, 5);
            body.Children.Add(_timelineGranularityBadge);

            _timelineBarsGrid = new Grid { Height = 88 };
            body.Children.Add(_timelineBarsGrid);

            sp.Children.Add(body);
            card.Child = sp;
            return card;
        }

        private UIElement BuildIpAttributionBody()
        {
            StackPanel sp = new StackPanel { Margin = new Thickness(10, 6, 10, 8) };
            WrapPanel legend = new WrapPanel { Margin = new Thickness(0, 0, 0, 5) };
            legend.Children.Add(MakeLegendSwatch(Color.FromRgb(56, 189, 248), "RDP"));
            legend.Children.Add(MakeLegendSwatch(Color.FromRgb(16, 185, 129), "SSH"));
            legend.Children.Add(MakeLegendSwatch(Color.FromRgb(167, 139, 250), "Console"));
            legend.Children.Add(MakeLegendSwatch(Color.FromRgb(244, 63, 94), "Failed"));
            sp.Children.Add(legend);

            _ipAttributionHost = new StackPanel();
            sp.Children.Add(_ipAttributionHost);
            return sp;
        }

        private UIElement BuildAccountAttributionBody()
        {
            StackPanel sp = new StackPanel { Margin = new Thickness(10, 6, 10, 8) };
            WrapPanel legend = new WrapPanel { Margin = new Thickness(0, 0, 0, 5) };
            legend.Children.Add(MakeLegendSwatch(Color.FromRgb(56, 189, 248), "RDP"));
            legend.Children.Add(MakeLegendSwatch(Color.FromRgb(16, 185, 129), "SSH"));
            legend.Children.Add(MakeLegendSwatch(Color.FromRgb(167, 139, 250), "Console"));
            legend.Children.Add(MakeLegendSwatch(Color.FromRgb(250, 204, 21), "Admin Elev"));
            sp.Children.Add(legend);

            _accountAttributionHost = new StackPanel();
            sp.Children.Add(_accountAttributionHost);
            return sp;
        }

        private Border BuildToggleableLedgerTableCard()
        {
            Border card = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(7),
                Margin = new Thickness(0, 0, 0, 8),
                ClipToBounds = true
            };

            StackPanel sp = new StackPanel();

            Border hdr = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(3, 0, 0, 1),
                Padding = new Thickness(9, 4, 8, 4),
                MinHeight = 28
            };
            Grid hdrGrid = new Grid();
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock title = WidgetTheme.MakeSingleLineText("ACCESS ATTRIBUTION LEDGER", 10.3, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            SetColumn(title, 0);
            hdrGrid.Children.Add(title);

            StackPanel modeBtns = new StackPanel { Orientation = Orientation.Horizontal };
            _tableModeIpBtn = WidgetTheme.MakeTacticalButton("IP Summary", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(7, 2, 7, 2));
            _tableModeIpBtn.MinHeight = 21;
            _tableModeIpBtn.Margin = new Thickness(0, 0, 3, 0);
            _tableModeIpBtn.Click += delegate { SetLedgerTableMode(false); };
            modeBtns.Children.Add(_tableModeIpBtn);

            _tableModeLedgerBtn = WidgetTheme.MakeTacticalButton("Event Ledger", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            _tableModeLedgerBtn.MinHeight = 21;
            _tableModeLedgerBtn.Click += delegate { SetLedgerTableMode(true); };
            modeBtns.Children.Add(_tableModeLedgerBtn);

            SetColumn(modeBtns, 1);
            hdrGrid.Children.Add(modeBtns);
            hdr.Child = hdrGrid;
            sp.Children.Add(hdr);

            _ledgerTablesHost = new Grid { MaxHeight = 255 };

            _ipSummaryGrid = new DataGrid { BorderThickness = new Thickness(0), MaxHeight = 255 };
            StyleSortableGrid(_ipSummaryGrid);
            _ipSummaryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Source / Process", "SourceDisplay", true, 128, 225));
            _ipSummaryGrid.Columns.Add(WidgetTheme.MakeAutoCol("State", "LiveBadge", true, 68, 95));
            _ipSummaryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Vectors", "VectorsSummary", false, 80, 150));
            _ipSummaryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Caller Binary", "CallerProcessName", true, 102, 180));
            _ipSummaryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Accounts", "AccountsSummary", true, 105, 200));
            _ipSummaryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Auth", "AuthCount", true, 44, 66));
            _ipSummaryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Elev", "ElevationCount", true, 44, 66));
            _ipSummaryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Fail", "FailedCount", true, 44, 66));
            _ipSummaryGrid.Columns.Add(WidgetTheme.MakeStarCol("Last Seen", "LastSeenLocal", true, 120));
            AttachIpSummaryContextMenu(_ipSummaryGrid);
            _ledgerTablesHost.Children.Add(_ipSummaryGrid);

            _eventLedgerGrid = new DataGrid
            {
                BorderThickness = new Thickness(0),
                MaxHeight = 255,
                Visibility = Visibility.Collapsed
            };
            StyleSortableGrid(_eventLedgerGrid);
            _eventLedgerGrid.Columns.Add(WidgetTheme.MakeAutoCol("Time", "TimestampLocal", true, 122, 152));
            _eventLedgerGrid.Columns.Add(WidgetTheme.MakeAutoCol("State", "StatusBadge", true, 82, 118));
            _eventLedgerGrid.Columns.Add(WidgetTheme.MakeAutoCol("Vector", "VectorKind", true, 62, 92));
            _eventLedgerGrid.Columns.Add(WidgetTheme.MakeAutoCol("Caller Process", "CallerProcessName", true, 106, 185));
            _eventLedgerGrid.Columns.Add(WidgetTheme.MakeAutoCol("Source", "SourceIp", true, 112, 190));
            _eventLedgerGrid.Columns.Add(WidgetTheme.MakeAutoCol("Account", "AccountDisplay", true, 108, 190));
            _eventLedgerGrid.Columns.Add(WidgetTheme.MakeStarCol("Privilege / Status Reason", "PrivilegeDisplay", false, 150));
            AttachEventLedgerContextMenu(_eventLedgerGrid);
            _ledgerTablesHost.Children.Add(_eventLedgerGrid);

            sp.Children.Add(_ledgerTablesHost);
            card.Child = sp;
            return card;
        }

        private void AttachIpSummaryContextMenu(DataGrid grid)
        {
            if (grid == null) return;
            grid.MouseDoubleClick += delegate
            {
                AccessIpSummaryRow r = grid.SelectedItem as AccessIpSummaryRow;
                if (r != null)
                {
                    PivotToProcessForensics(r.CallerPid, r.CallerProcessName, r.CallerProcessPath, r.VectorsSummary);
                }
            };
            grid.MouseRightButtonUp += delegate(object sender, MouseButtonEventArgs e)
            {
                DependencyObject dep = e.OriginalSource as DependencyObject;
                while (dep != null && !(dep is DataGridRow))
                {
                    dep = VisualTreeHelper.GetParent(dep);
                }
                DataGridRow dgr = dep as DataGridRow;
                if (dgr != null && dgr.Item != null)
                {
                    grid.SelectedItem = dgr.Item;
                }

                AccessIpSummaryRow r = grid.SelectedItem as AccessIpSummaryRow;
                if (r == null) return;

                ContextMenu cm = WidgetTheme.MakeBlueTeamContextMenu();
                string procTag = !string.IsNullOrEmpty(r.CallerProcessName)
                    ? (" [" + r.CallerProcessName + (r.CallerPid > 0 ? (" PID " + r.CallerPid) : "") + "]")
                    : "";
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "Analyze Process, Service, Registry & Binary (Traffic Analysis)" + procTag,
                    WidgetTheme.BrushEmerald,
                    true,
                    delegate
                    {
                        PivotToProcessForensics(r.CallerPid, r.CallerProcessName, r.CallerProcessPath, r.VectorsSummary);
                    }));
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Source / Process Identifier", WidgetTheme.BrushCyan, true, delegate
                {
                    Clipboard.SetText(r.SourceDisplay ?? "");
                    if (_setFooterNotice != null) _setFooterNotice("Copied source identifier -> " + (r.SourceDisplay ?? ""));
                }));
                if (!string.IsNullOrEmpty(r.CallerProcessPath) || !string.IsNullOrEmpty(r.CallerProcessName))
                {
                    cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Caller Binary Path", WidgetTheme.BrushTextPrimary, true, delegate
                    {
                        string val = !string.IsNullOrEmpty(r.CallerProcessPath) ? r.CallerProcessPath : r.CallerProcessName;
                        Clipboard.SetText(val ?? "");
                        if (_setFooterNotice != null) _setFooterNotice("Copied caller binary -> " + val);
                    }));
                }
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Full Access Attribution Summary Row", WidgetTheme.BrushTextSecondary, true, delegate
                {
                    string line = string.Format("{0} | {1} | Vectors: {2} | Binary: {3} (PID {4}) | Accounts: {5} | Auth:{6} Elev:{7} Fail:{8} | Last: {9}",
                        r.SourceDisplay, r.LiveBadge, r.VectorsSummary, r.CallerProcessName ?? "—", r.CallerPid, r.AccountsSummary, r.AuthCount, r.ElevationCount, r.FailedCount, r.LastSeenLocal);
                    Clipboard.SetText(line);
                    if (_setFooterNotice != null) _setFooterNotice("Copied access attribution summary row to clipboard.");
                }));

                cm.PlacementTarget = grid;
                cm.Placement = PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
        }

        private void AttachEventLedgerContextMenu(DataGrid grid)
        {
            if (grid == null) return;
            grid.MouseDoubleClick += delegate
            {
                AccessLedgerEventRow r = grid.SelectedItem as AccessLedgerEventRow;
                if (r != null)
                {
                    PivotToProcessForensics(r.CallerPid, r.CallerProcessName, r.CallerProcessPath, r.VectorKind);
                }
            };
            grid.MouseRightButtonUp += delegate(object sender, MouseButtonEventArgs e)
            {
                DependencyObject dep = e.OriginalSource as DependencyObject;
                while (dep != null && !(dep is DataGridRow))
                {
                    dep = VisualTreeHelper.GetParent(dep);
                }
                DataGridRow dgr = dep as DataGridRow;
                if (dgr != null && dgr.Item != null)
                {
                    grid.SelectedItem = dgr.Item;
                }

                AccessLedgerEventRow r = grid.SelectedItem as AccessLedgerEventRow;
                if (r == null) return;

                ContextMenu cm = WidgetTheme.MakeBlueTeamContextMenu();
                string procTag = !string.IsNullOrEmpty(r.CallerProcessName)
                    ? (" [" + r.CallerProcessName + (r.CallerPid > 0 ? (" PID " + r.CallerPid) : "") + "]")
                    : "";
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "Analyze Process, Service, Registry & Binary (Traffic Analysis)" + procTag,
                    WidgetTheme.BrushEmerald,
                    true,
                    delegate
                    {
                        PivotToProcessForensics(r.CallerPid, r.CallerProcessName, r.CallerProcessPath, r.VectorKind);
                    }));
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Source & Account IOCs", WidgetTheme.BrushCyan, true, delegate
                {
                    Clipboard.SetText((r.SourceIp ?? "") + " | " + (r.AccountDisplay ?? ""));
                    if (_setFooterNotice != null) _setFooterNotice("Copied Source & Account IOCs to clipboard.");
                }));
                if (!string.IsNullOrEmpty(r.CallerProcessPath) || !string.IsNullOrEmpty(r.CallerProcessName))
                {
                    cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Caller Binary & Service", WidgetTheme.BrushTextPrimary, true, delegate
                    {
                        string val = (!string.IsNullOrEmpty(r.CallerProcessPath) ? r.CallerProcessPath : r.CallerProcessName) +
                            (!string.IsNullOrEmpty(r.AssociatedService) ? (" | Service: " + r.AssociatedService) : "");
                        Clipboard.SetText(val);
                        if (_setFooterNotice != null) _setFooterNotice("Copied caller binary & service to clipboard.");
                    }));
                }
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Complete Event Ledger Forensic Record", WidgetTheme.BrushTextSecondary, true, delegate
                {
                    string line = string.Format("{0} | {1} | {2} ({3}) | Src: {4} | Acct: {5} | Proc: {6} (PID {7}) | Path: {8} | {9} | {10}",
                        r.TimestampLocal, r.StatusBadge, r.VectorKind, r.EventCodeDisplay, r.SourceIp, r.AccountDisplay,
                        r.CallerProcessName ?? "—", r.CallerPid, r.CallerProcessPath ?? "—", r.PrivilegeDisplay, r.Detail);
                    Clipboard.SetText(line);
                    if (_setFooterNotice != null) _setFooterNotice("Copied full event ledger record to clipboard.");
                }));

                cm.PlacementTarget = grid;
                cm.Placement = PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
        }

        private void SetLedgerTableMode(bool showLedger)
        {
            _showingLedgerTable = showLedger;
            _ipSummaryGrid.Visibility = showLedger ? Visibility.Collapsed : Visibility.Visible;
            _eventLedgerGrid.Visibility = showLedger ? Visibility.Visible : Visibility.Collapsed;

            Button ipStyle = !showLedger
                ? WidgetTheme.MakeTacticalButton("IP Summary", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(7, 2, 7, 2))
                : WidgetTheme.MakeTacticalButton("IP Summary", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            _tableModeIpBtn.Template = ipStyle.Template;
            _tableModeIpBtn.Foreground = !showLedger ? WidgetTheme.BrushEmerald : WidgetTheme.BrushTextSecondary;

            Button ledStyle = showLedger
                ? WidgetTheme.MakeTacticalButton("Event Ledger", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(7, 2, 7, 2))
                : WidgetTheme.MakeTacticalButton("Event Ledger", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            _tableModeLedgerBtn.Template = ledStyle.Template;
            _tableModeLedgerBtn.Foreground = showLedger ? WidgetTheme.BrushEmerald : WidgetTheme.BrushTextSecondary;
        }

        private static Border WrapDockCard(string title, Brush accent, UIElement body)
        {
            Border card = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(7),
                Margin = new Thickness(0, 0, 0, 8),
                ClipToBounds = true
            };
            StackPanel sp = new StackPanel();
            Border hdr = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = accent,
                BorderThickness = new Thickness(3, 0, 0, 1),
                Padding = new Thickness(9, 4, 8, 4),
                MinHeight = 27,
                Child = WidgetTheme.MakeSingleLineText(title, 10.3, FontWeights.Bold, accent, WidgetTheme.FontMono)
            };
            sp.Children.Add(hdr);
            sp.Children.Add(body);
            card.Child = sp;
            return card;
        }

        // =========================================================================
        // APPLY REPORT -> REBUILD DOCK CHARTS + MULTI-VIEWPOINT TOPOLOGY MAP
        // =========================================================================
        public void ApplyReport(AccessTopologyReport rep)
        {
            if (rep == null) return;
            _currentReport = rep;

            int authTotal = Math.Max(0, rep.TotalRdpEvents + rep.TotalSshEvents + rep.TotalConsoleEvents);
            if (_kpiLiveVal != null) _kpiLiveVal.Text = rep.LiveSessionsCount.ToString();
            if (_kpiAuthVal != null) _kpiAuthVal.Text = authTotal.ToString();
            if (_kpiSshVal != null) _kpiSshVal.Text = rep.TotalSshEvents.ToString();
            if (_kpiRdpVal != null) _kpiRdpVal.Text = rep.TotalRdpEvents.ToString();
            if (_kpiElevVal != null) _kpiElevVal.Text = rep.TotalElevationEvents.ToString();
            if (_kpiFailVal != null) _kpiFailVal.Text = rep.TotalFailedProbes.ToString();

            RebuildTimelineChart(rep);
            RebuildStackedHorizontalMatrix(_ipAttributionHost, rep.SourceIpBars, 7);
            RebuildStackedHorizontalMatrix(_accountAttributionHost, rep.AccountBars, 7);

            if (!string.Equals(_activeVectorFilter, "ALL", StringComparison.OrdinalIgnoreCase))
            {
                ApplyActiveVectorFilterToCurrentReport();
            }
            else
            {
                BindCardGrid(_ipSummaryGrid, rep.IpSummaryRows ?? new List<AccessIpSummaryRow>());
                BindCardGrid(_eventLedgerGrid, rep.EventLedgerRows ?? new List<AccessLedgerEventRow>());
                RenderAccessTopologyGraph(rep);
            }

            if (_refreshPopoutCallback != null)
            {
                _refreshPopoutCallback();
            }
        }

        private void RebuildTimelineChart(AccessTopologyReport rep)
        {
            _timelineBarsGrid.Children.Clear();
            _timelineBarsGrid.ColumnDefinitions.Clear();

            List<AccessTimelineBucket> buckets = rep.TimelineBuckets ?? new List<AccessTimelineBucket>();
            if (buckets.Count == 0)
            {
                _timelineGranularityBadge.Text = "No timeline events in selected window.";
                return;
            }

            _timelineGranularityBadge.Text = rep.HourlyGranularity
                ? ("Hourly breakdown (" + rep.StartLocalDisplay + " .. " + rep.EndLocalDisplay + ")")
                : ("Daily buckets (" + rep.WindowLabel + ") — click any day bar to zoom into 24-hour breakdown");

            int maxTotal = 1;
            for (int i = 0; i < buckets.Count; i++)
            {
                if (buckets[i].TotalCount > maxTotal) maxTotal = buckets[i].TotalCount;
            }

            int labelStride = buckets.Count > 16 ? (buckets.Count > 45 ? 10 : 4) : 1;

            for (int i = 0; i < buckets.Count; i++)
            {
                _timelineBarsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                AccessTimelineBucket b = buckets[i];

                Grid col = new Grid
                {
                    Margin = new Thickness(1, 0, 1, 0),
                    Background = Brushes.Transparent,
                    Cursor = !rep.HourlyGranularity ? Cursors.Hand : Cursors.Arrow,
                    ToolTip = string.Format(
                        "{0}\nTotal: {1} (RDP: {2} · SSH: {3} · Console: {4} · Elevation: {5} · Failed: {6}){7}",
                        b.BucketKey,
                        b.TotalCount,
                        b.RdpCount,
                        b.SshCount,
                        b.ConsoleCount,
                        b.ElevationCount,
                        b.FailedCount,
                        !rep.HourlyGranularity ? "\nClick to drill down into 24-hour view" : "")
                };
                col.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
                col.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

                double maxBarPx = 66.0;
                double barTotalPx = b.TotalCount > 0
                    ? Math.Max(6.0, Math.Round((b.TotalCount / (double)maxTotal) * maxBarPx))
                    : 2.0;

                StackPanel barStack = new StackPanel
                {
                    VerticalAlignment = VerticalAlignment.Bottom,
                    Height = barTotalPx,
                    ClipToBounds = true
                };

                if (b.TotalCount <= 0)
                {
                    barStack.Children.Add(new Border
                    {
                        Height = 2,
                        Background = WidgetTheme.BrushBorder,
                        CornerRadius = new CornerRadius(1)
                    });
                }
                else
                {
                    AddVerticalSegment(barStack, b.FailedCount, b.TotalCount, barTotalPx, BrushFailed);
                    AddVerticalSegment(barStack, b.ElevationCount, b.TotalCount, barTotalPx, BrushElevation);
                    AddVerticalSegment(barStack, b.RdpCount, b.TotalCount, barTotalPx, BrushRdp);
                    AddVerticalSegment(barStack, b.SshCount, b.TotalCount, barTotalPx, BrushSsh);
                    AddVerticalSegment(barStack, b.ConsoleCount, b.TotalCount, barTotalPx, BrushConsole);
                }

                if (!rep.HourlyGranularity && !string.IsNullOrEmpty(b.DayFilterDate))
                {
                    string capturedDay = b.DayFilterDate;
                    col.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
                    {
                        e.Handled = true;
                        DrillIntoDay24Hours(capturedDay);
                    };
                }

                SetRow(barStack, 0);
                col.Children.Add(barStack);

                string tickText = (i % labelStride == 0 || i == buckets.Count - 1) ? b.ShortLabel : "";
                TextBlock tick = WidgetTheme.MakeSingleLineText(tickText, 8.8, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
                tick.HorizontalAlignment = HorizontalAlignment.Center;
                tick.Margin = new Thickness(0, 2, 0, 0);
                SetRow(tick, 1);
                col.Children.Add(tick);

                SetColumn(col, i);
                _timelineBarsGrid.Children.Add(col);
            }
        }

        private static void AddVerticalSegment(StackPanel stack, int segCount, int totalCount, double totalPx, Brush brush)
        {
            if (segCount <= 0 || totalCount <= 0) return;
            double h = Math.Max(2.0, (segCount / (double)totalCount) * totalPx);
            stack.Children.Add(new Border
            {
                Height = h,
                Background = brush
            });
        }

        private void DrillIntoDay24Hours(string yyyyMmDd)
        {
            if (string.IsNullOrEmpty(yyyyMmDd)) return;
            _activeWindowPreset = "Custom";
            _fromBox.Text = yyyyMmDd + " 00:00";
            _toBox.Text = yyyyMmDd + " 23:59";
            SyncPresetButtonsVisual();
            if (_timelineBackBtn != null)
            {
                _timelineBackBtn.Visibility = Visibility.Visible;
            }
            RequestQueryNow(false);
        }

        private static void RebuildStackedHorizontalMatrix(StackPanel host, List<AccessAttributionBar> rows, int cap)
        {
            if (host == null) return;
            host.Children.Clear();
            if (rows == null || rows.Count == 0)
            {
                host.Children.Add(WidgetTheme.MakeSingleLineText("No attributed sessions in window.", 10.2, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi));
                return;
            }

            int maxTotal = 1;
            int limit = Math.Min(cap, rows.Count);
            for (int i = 0; i < limit; i++)
            {
                if (rows[i].TotalCount > maxTotal) maxTotal = rows[i].TotalCount;
            }

            for (int i = 0; i < limit; i++)
            {
                AccessAttributionBar r = rows[i];
                Grid line = new Grid { Margin = new Thickness(0, 2.5, 0, 2.5) };
                line.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(148) });
                line.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                line.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(38) });

                string dispLabel = (r.IsLive ? "● " : "") + (r.Label ?? "—");
                TextBlock lbl = WidgetTheme.MakeSingleLineText(
                    dispLabel,
                    10.1,
                    r.IsLive ? FontWeights.Bold : FontWeights.SemiBold,
                    r.IsLive ? WidgetTheme.BrushEmerald : WidgetTheme.BrushTextPrimary,
                    WidgetTheme.FontMono);
                lbl.ToolTip = r.Label + (!string.IsNullOrEmpty(r.SubLabel) ? (" (" + r.SubLabel + ")") : "");
                SetColumn(lbl, 0);
                line.Children.Add(lbl);

                Border track = new Border
                {
                    Height = 10,
                    CornerRadius = new CornerRadius(4),
                    Background = WidgetTheme.BrushInputBg,
                    BorderBrush = WidgetTheme.BrushBorder,
                    BorderThickness = new Thickness(1),
                    VerticalAlignment = VerticalAlignment.Center,
                    ClipToBounds = true,
                    ToolTip = string.Format("{0} — RDP: {1}, SSH: {2}, Console: {3}, Elevation: {4}, Failed: {5}",
                        r.Label, r.RdpCount, r.SshCount, r.ConsoleCount, r.ElevationCount, r.FailedCount)
                };

                double fillRatio = WidgetTheme.ClampSafe(r.TotalCount / (double)maxTotal, 0.03, 1.0);
                Grid outerBar = new Grid();
                outerBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(fillRatio, GridUnitType.Star) });
                outerBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(Math.Max(0.0, 1.0 - fillRatio), GridUnitType.Star) });

                Grid segGrid = new Grid();
                int segCol = 0;
                AddHorizontalSegment(segGrid, ref segCol, r.RdpCount, BrushRdp);
                AddHorizontalSegment(segGrid, ref segCol, r.SshCount, BrushSsh);
                AddHorizontalSegment(segGrid, ref segCol, r.ConsoleCount, BrushConsole);
                AddHorizontalSegment(segGrid, ref segCol, r.ElevationCount, BrushElevation);
                AddHorizontalSegment(segGrid, ref segCol, r.FailedCount, BrushFailed);

                SetColumn(segGrid, 0);
                outerBar.Children.Add(segGrid);
                track.Child = outerBar;
                SetColumn(track, 1);
                line.Children.Add(track);

                TextBlock countTxt = WidgetTheme.MakeSingleLineText(r.TotalCount.ToString(), 10.2, FontWeights.Bold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
                countTxt.HorizontalAlignment = HorizontalAlignment.Right;
                SetColumn(countTxt, 2);
                line.Children.Add(countTxt);

                host.Children.Add(line);
            }
        }

        private static void AddHorizontalSegment(Grid segGrid, ref int colIdx, int count, Brush brush)
        {
            if (count <= 0) return;
            segGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(count, GridUnitType.Star) });
            Border seg = new Border { Background = brush };
            SetColumn(seg, colIdx);
            segGrid.Children.Add(seg);
            colIdx++;
        }

        // =========================================================================
        // 3-VIEWPOINT TOPOLOGY ENGINE: TIERED FLOW, WATERFALL & HOST CORE ORBIT
        // =========================================================================
        private void RenderAccessTopologyGraph(AccessTopologyReport rep)
        {
            _camera.BackdropLayer.Children.Clear();
            _camera.EdgeLayer.Children.Clear();
            _camera.NodeLayer.Children.Clear();
            _liveNodeRects.Clear();
            _liveNodeBoxes.Clear();
            _liveNodeNormalBorders.Clear();
            _liveNodeNormalThickness.Clear();
            _liveNodeCallouts.Clear();
            _livePulseBadges.Clear();
            _portPlusBadges.Clear();

            string viewNameLabel = _activeViewpoint == ViewWaterfall ? "WATERFALL"
                : (_activeViewpoint == ViewHostCoreOrbit ? "ORBIT" : "TIERED");
            _mapHeaderTitle.Text = string.Format(
                "TOPOLOGY · {0} ({1})",
                viewNameLabel,
                rep != null && !string.IsNullOrEmpty(rep.WindowLabel) ? rep.WindowLabel : _activeWindowPreset);

            if (rep == null || rep.GraphNodes == null || rep.GraphNodes.Count == 0)
            {
                Border emptyCard = new Border
                {
                    Width = 520,
                    Height = 84,
                    Background = WidgetTheme.BrushCardAltBg,
                    BorderBrush = WidgetTheme.BrushBorderBright,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(8),
                    Padding = new Thickness(14)
                };
                emptyCard.Child = new TextBlock
                {
                    Text = "No logon, SSH, RDP, or privilege events matched the selected time window.",
                    Foreground = WidgetTheme.BrushTextSecondary,
                    FontFamily = WidgetTheme.FontUi,
                    FontSize = 12.2,
                    TextAlignment = TextAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center
                };
                Canvas.SetLeft(emptyCard, 40);
                Canvas.SetTop(emptyCard, 40);
                _camera.NodeLayer.Children.Add(emptyCard);
                _liveNodeRects["__empty__"] = new Rect(40, 40, 520, 84);
                _camera.FitToBounds(false);
                return;
            }

            RebuildHierarchyMaps(rep);

            for (int i = 0; i < rep.GraphNodes.Count; i++)
            {
                AccessGraphNode n = rep.GraphNodes[i];
                if (n == null || string.IsNullOrEmpty(n.Id)) continue;
                Size sz = MeasureAccessNodeBox(n);
                Rect initRect = new Rect(0, 0, sz.Width, sz.Height);
                _liveNodeRects[n.Id] = initRect;
                DrawAccessNodeCard(n, initRect);
            }

            if (_activeViewpoint == ViewWaterfall)
            {
                ApplyWaterfallLayout(rep);
            }
            else if (_activeViewpoint == ViewHostCoreOrbit)
            {
                ApplyHostCoreOrbitLayout(rep);
            }
            else
            {
                ApplyTieredFlowLayout(rep);
            }

            // Overlay any user-dragged custom coordinates saved specifically for this viewpoint
            ApplySavedViewpointCoordinates();
            SyncCollapsedVisibility();

            if (_camera.AutoFit)
            {
                _camera.FitToBounds(false);
            }
        }

        private void ApplyTieredFlowLayout(AccessTopologyReport rep)
        {
            double[] tierX = new double[] { 24.0, 424.0, 824.0, 1224.0 };
            string[] stageHeaders = new string[]
            {
                "TIER 1 · SOURCE IPs & CONSOLE",
                "TIER 2 · HOST ENTRY VECTORS",
                "TIER 3 · WINDOWS ACCOUNTS",
                "TIER 4 · PRIVILEGE ELEVATION"
            };

            List<AccessGraphNode>[] cols = PartitionVisibleNodesByTier(rep);
            double maxColHeight = 200.0;
            double[] colHeights = new double[4];
            double vGap = 28.0;

            for (int t = 0; t < 4; t++)
            {
                double h = 0.0;
                for (int i = 0; i < cols[t].Count; i++)
                {
                    h += _liveNodeRects[cols[t][i].Id].Height + (i > 0 ? vGap : 0.0);
                }
                colHeights[t] = h;
                if (h > maxColHeight) maxColHeight = h;
            }

            double startBaseY = 58.0;
            for (int t = 0; t < 4; t++)
            {
                DrawBackdropBanner(tierX[t], 8.0, 290.0, stageHeaders[t]);
                double curY = startBaseY + Math.Max(0.0, (maxColHeight - colHeights[t]) * 0.5);
                for (int i = 0; i < cols[t].Count; i++)
                {
                    AccessGraphNode n = cols[t][i];
                    Rect r = _liveNodeRects[n.Id];
                    SetNodePosition(n.Id, new Rect(Math.Round(tierX[t]), Math.Round(curY), r.Width, r.Height));
                    curY += r.Height + vGap;
                }
            }
        }

        private void ApplyWaterfallLayout(AccessTopologyReport rep)
        {
            string[] stageTitles = new string[]
            {
                "▼ STAGE 1 — ORIGINATING SOURCE IPs, BASTIONS & PHYSICAL CONSOLE",
                "▼ STAGE 2 — HOST ENTRY VECTORS (RDP 3389 · OPENSSH 22 · WINLOGON)",
                "▼ STAGE 3 — AUTHENTICATED WINDOWS SECURITY PRINCIPALS",
                "▼ STAGE 4 — PRIVILEGE SWITCH & ADMIN SPLIT-TOKEN ELEVATION"
            };

            List<AccessGraphNode>[] tiers = PartitionVisibleNodesByTier(rep);
            double stageCenterX = 720.0;
            double hGap = 24.0;
            double rowGap = 22.0;
            double stageGap = 62.0;
            double curY = 18.0;

            for (int t = 0; t < 4; t++)
            {
                List<AccessGraphNode> list = tiers[t];
                if (list.Count == 0) continue;

                DrawBackdropBanner(stageCenterX - 310.0, curY, 620.0, stageTitles[t]);
                curY += 46.0;

                int idx = 0;
                while (idx < list.Count)
                {
                    int take = Math.Min(5, list.Count - idx);
                    double rowW = 0.0;
                    double rowMaxH = 0.0;
                    for (int k = 0; k < take; k++)
                    {
                        Rect r = _liveNodeRects[list[idx + k].Id];
                        rowW += r.Width + (k > 0 ? hGap : 0.0);
                        if (r.Height > rowMaxH) rowMaxH = r.Height;
                    }

                    double rx = Math.Round(stageCenterX - (rowW * 0.5));
                    for (int k = 0; k < take; k++)
                    {
                        AccessGraphNode n = list[idx + k];
                        Rect r = _liveNodeRects[n.Id];
                        SetNodePosition(n.Id, new Rect(rx, Math.Round(curY), r.Width, r.Height));
                        rx += r.Width + hGap;
                    }
                    curY += rowMaxH + rowGap;
                    idx += take;
                }
                curY += stageGap - rowGap;
            }
        }

        private void ApplyHostCoreOrbitLayout(AccessTopologyReport rep)
        {
            Point center = new Point(720.0, 500.0);
            double rInner = 235.0;
            double rMiddle = 405.0;
            double rOuter = 585.0;

            DrawOrbitGuideRing(center, rInner, "ACCOUNTS RING");
            DrawOrbitGuideRing(center, rMiddle, "ENTRY VECTORS RING");
            DrawOrbitGuideRing(center, rOuter, "PERIMETER ORIGINS RING");

            List<AccessGraphNode>[] tiers = PartitionVisibleNodesByTier(rep);

            // Tier 3 (Privilege Elevation) at Bullseye Core
            if (tiers[3].Count == 0)
            {
                Border coreBadge = new Border
                {
                    Width = 190,
                    Height = 46,
                    Background = FrozenAlphaBrush(180, 14, 22, 34),
                    BorderBrush = BrushElevation,
                    BorderThickness = new Thickness(1.5),
                    CornerRadius = new CornerRadius(23),
                    Child = WidgetTheme.MakeSingleLineText(
                        "◎ " + (rep.HostMachineLabel ?? "HOST CORE"),
                        11.2,
                        FontWeights.Bold,
                        BrushElevation,
                        WidgetTheme.FontMono)
                };
                ((TextBlock)coreBadge.Child).HorizontalAlignment = HorizontalAlignment.Center;
                Canvas.SetLeft(coreBadge, center.X - 95.0);
                Canvas.SetTop(coreBadge, center.Y - 23.0);
                _camera.BackdropLayer.Children.Add(coreBadge);
            }
            else if (tiers[3].Count == 1)
            {
                Rect r = _liveNodeRects[tiers[3][0].Id];
                SetNodePosition(tiers[3][0].Id, new Rect(Math.Round(center.X - (r.Width * 0.5)), Math.Round(center.Y - (r.Height * 0.5)), r.Width, r.Height));
            }
            else
            {
                PlaceNodesOnRing(tiers[3], center, 108.0, -Math.PI * 0.5, null);
            }

            // Tier 2 (Accounts) on Inner Ring (staggered angle so cards fan out around the bullseye)
            PlaceNodesOnRing(tiers[2], center, rInner, 0.0, null);

            // Tier 1 (Entry Vectors) on Middle Ring — record each vector's angle so Tier 0 perimeter sources align cleanly!
            Dictionary<string, double> vectorAngles = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
            PlaceNodesOnRing(tiers[1], center, rMiddle, -Math.PI * 0.5, vectorAngles);

            // Tier 0 (Perimeter Sources) sorted by their connected Tier 1 Entry Vector angle
            Dictionary<string, double> desiredSourceAngle = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < tiers[0].Count; i++)
            {
                AccessGraphNode sNode = tiers[0][i];
                double ang = -Math.PI * 0.5;
                if (rep.GraphEdges != null)
                {
                    for (int e = 0; e < rep.GraphEdges.Count; e++)
                    {
                        AccessGraphEdge edge = rep.GraphEdges[e];
                        if (edge != null && string.Equals(edge.FromId, sNode.Id, StringComparison.OrdinalIgnoreCase))
                        {
                            double va;
                            if (vectorAngles.TryGetValue(edge.ToId, out va))
                            {
                                ang = va;
                                break;
                            }
                        }
                    }
                }
                desiredSourceAngle[sNode.Id] = ang;
            }

            tiers[0].Sort(delegate(AccessGraphNode a, AccessGraphNode b)
            {
                double aa = desiredSourceAngle[a.Id];
                double ab = desiredSourceAngle[b.Id];
                int cmp = aa.CompareTo(ab);
                if (cmp != 0) return cmp;
                return string.Compare(a.Id, b.Id, StringComparison.Ordinal);
            });

            PlaceNodesOnRing(tiers[0], center, rOuter, -Math.PI * 0.5, null);

            // 16-Iteration Bounding-Box Overlap Relaxation Pass across all visible orbit cards
            List<string> allVisibleIds = new List<string>();
            for (int t = 0; t < 4; t++)
            {
                for (int i = 0; i < tiers[t].Count; i++)
                {
                    allVisibleIds.Add(tiers[t][i].Id);
                }
            }

            const double pad = 14.0;
            for (int iter = 0; iter < 16; iter++)
            {
                bool movedAny = false;
                for (int i = 0; i < allVisibleIds.Count; i++)
                {
                    for (int j = i + 1; j < allVisibleIds.Count; j++)
                    {
                        string idA = allVisibleIds[i];
                        string idB = allVisibleIds[j];
                        Rect a = _liveNodeRects[idA];
                        Rect b = _liveNodeRects[idB];

                        double ax = a.Left + (a.Width * 0.5);
                        double ay = a.Top + (a.Height * 0.5);
                        double bx = b.Left + (b.Width * 0.5);
                        double by = b.Top + (b.Height * 0.5);

                        double overlapX = ((a.Width + b.Width) * 0.5) + pad - Math.Abs(ax - bx);
                        double overlapY = ((a.Height + b.Height) * 0.5) + (pad + 10.0) - Math.Abs(ay - by);

                        if (overlapX > 0.0 && overlapY > 0.0)
                        {
                            movedAny = true;
                            if (overlapX < overlapY)
                            {
                                double push = (overlapX * 0.52) * (ax <= bx ? -1.0 : 1.0);
                                SetNodePosition(idA, new Rect(Math.Round(a.Left + push), a.Top, a.Width, a.Height));
                                SetNodePosition(idB, new Rect(Math.Round(b.Left - push), b.Top, b.Width, b.Height));
                            }
                            else
                            {
                                double push = (overlapY * 0.52) * (ay <= by ? -1.0 : 1.0);
                                SetNodePosition(idA, new Rect(a.Left, Math.Round(a.Top + push), a.Width, a.Height));
                                SetNodePosition(idB, new Rect(b.Left, Math.Round(b.Top - push), b.Width, b.Height));
                            }
                        }
                    }
                }
                if (!movedAny) break;
            }
        }

        private void PlaceNodesOnRing(
            List<AccessGraphNode> nodes,
            Point center,
            double radius,
            double startAngleRad,
            Dictionary<string, double> outAngles)
        {
            if (nodes == null || nodes.Count == 0) return;
            int count = nodes.Count;
            for (int i = 0; i < count; i++)
            {
                double ang = startAngleRad + ((2.0 * Math.PI * i) / count);
                if (outAngles != null)
                {
                    outAngles[nodes[i].Id] = ang;
                }
                Rect r = _liveNodeRects[nodes[i].Id];
                double cx = center.X + (Math.Cos(ang) * radius);
                double cy = center.Y + (Math.Sin(ang) * radius * 0.78);
                SetNodePosition(nodes[i].Id, new Rect(Math.Round(cx - (r.Width * 0.5)), Math.Round(cy - (r.Height * 0.5)), r.Width, r.Height));
            }
        }

        private void DrawBackdropBanner(double x, double y, double width, string label)
        {
            Border b = new Border
            {
                Width = width,
                Background = FrozenAlphaBrush(150, 11, 17, 27),
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(8, 3, 8, 3)
            };
            TextBlock tb = WidgetTheme.MakeSingleLineText(label, 9.6, FontWeights.Bold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            tb.HorizontalAlignment = HorizontalAlignment.Center;
            b.Child = tb;
            Canvas.SetLeft(b, x);
            Canvas.SetTop(b, y);
            _camera.BackdropLayer.Children.Add(b);
        }

        private void DrawOrbitGuideRing(Point center, double radius, string ringTitle)
        {
            double rx = radius;
            double ry = radius * 0.78;
            Ellipse ring = new Ellipse
            {
                Width = rx * 2.0,
                Height = ry * 2.0,
                Stroke = FrozenAlphaBrush(90, 32, 108, 78),
                StrokeThickness = 1.2,
                StrokeDashArray = new DoubleCollection(new double[] { 5.0, 4.0 })
            };
            Canvas.SetLeft(ring, center.X - rx);
            Canvas.SetTop(ring, center.Y - ry);
            _camera.BackdropLayer.Children.Add(ring);

            TextBlock lbl = WidgetTheme.MakeSingleLineText(ringTitle, 9.0, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
            Canvas.SetLeft(lbl, center.X - 48.0);
            Canvas.SetTop(lbl, center.Y - ry - 14.0);
            _camera.BackdropLayer.Children.Add(lbl);
        }

        private bool IsNodeFilteredOutByVector(AccessGraphNode n)
        {
            if (n == null || string.Equals(_activeVectorFilter, "ALL", StringComparison.OrdinalIgnoreCase))
                return false;
            string k = (n.Kind ?? "").ToUpperInvariant();
            string cal = (n.Callout ?? "").ToUpperInvariant();
            string sub = (n.Subtitle ?? "").ToUpperInvariant();
            if (_activeVectorFilter == "RDP")
            {
                return !(k.Contains("RDP") || cal.Contains("RDP") || sub.Contains("RDP") || n.Tier >= 2);
            }
            if (_activeVectorFilter == "SSH")
            {
                return !(k.Contains("SSH") || cal.Contains("SSH") || sub.Contains("SSH") || n.Tier >= 2);
            }
            if (_activeVectorFilter == "CONSOLE")
            {
                return !(k.Contains("CONSOLE") || k.Contains("LOCAL") || cal.Contains("CONSOLE") || cal.Contains("LOCAL") || n.Tier >= 2);
            }
            if (_activeVectorFilter == "ELEVATION")
            {
                return !(n.Tier >= 2 || k.Contains("PRIV"));
            }
            if (_activeVectorFilter == "FAILED")
            {
                return !(n.IsFailed || k.Contains("FAIL") || k.Contains("LOCAL") || n.Tier == 1);
            }
            return false;
        }

        private bool IsNodeHiddenOrFiltered(string nodeId)
        {
            if (IsNodeHiddenByCollapse(nodeId)) return true;
            if (string.Equals(_activeVectorFilter, "ALL", StringComparison.OrdinalIgnoreCase)) return false;
            AccessGraphNode n;
            if (_graphNodeLookup.TryGetValue(nodeId, out n))
            {
                return IsNodeFilteredOutByVector(n);
            }
            return false;
        }

        private List<AccessGraphNode>[] PartitionVisibleNodesByTier(AccessTopologyReport rep)
        {
            List<AccessGraphNode>[] cols = new List<AccessGraphNode>[4];
            for (int t = 0; t < 4; t++) cols[t] = new List<AccessGraphNode>();

            for (int i = 0; i < rep.GraphNodes.Count; i++)
            {
                AccessGraphNode n = rep.GraphNodes[i];
                if (n == null || string.IsNullOrEmpty(n.Id) || IsNodeHiddenOrFiltered(n.Id)) continue;
                int tier = n.Tier < 0 ? 0 : (n.Tier > 3 ? 3 : n.Tier);
                cols[tier].Add(n);
            }
            return cols;
        }

        // =========================================================================
        // HIERARCHY, PER-VIEWPOINT PERSISTENCE, GLOWING "+" BADGES & SELECTION
        // =========================================================================
        private void RebuildHierarchyMaps(AccessTopologyReport rep)
        {
            _nodeParentMap.Clear();
            _nodeChildrenMap.Clear();
            _graphNodeLookup.Clear();
            if (rep == null || rep.GraphNodes == null) return;

            for (int i = 0; i < rep.GraphNodes.Count; i++)
            {
                AccessGraphNode n = rep.GraphNodes[i];
                if (n != null && !string.IsNullOrEmpty(n.Id))
                {
                    _graphNodeLookup[n.Id] = n;
                }
            }

            if (rep.GraphEdges != null)
            {
                for (int i = 0; i < rep.GraphEdges.Count; i++)
                {
                    AccessGraphEdge e = rep.GraphEdges[i];
                    if (e == null || string.IsNullOrEmpty(e.FromId) || string.IsNullOrEmpty(e.ToId)) continue;
                    if (string.Equals(e.FromId, e.ToId, StringComparison.OrdinalIgnoreCase)) continue;
                    if (!_graphNodeLookup.ContainsKey(e.FromId) || !_graphNodeLookup.ContainsKey(e.ToId)) continue;
                    if (_nodeParentMap.ContainsKey(e.ToId)) continue;

                    _nodeParentMap[e.ToId] = e.FromId;
                    List<string> kids;
                    if (!_nodeChildrenMap.TryGetValue(e.FromId, out kids))
                    {
                        kids = new List<string>();
                        _nodeChildrenMap[e.FromId] = kids;
                    }
                    kids.Add(e.ToId);
                }
            }
        }

        private void LoadCollapsedSetForActiveViewpoint()
        {
            _collapsedNodeIds.Clear();
            if (_persistedLayout == null || _persistedLayout.CollapsedNodes == null) return;
            for (int i = 0; i < _persistedLayout.CollapsedNodes.Count; i++)
            {
                AccessSavedCollapsedEntry c = _persistedLayout.CollapsedNodes[i];
                if (c != null &&
                    string.Equals(c.Viewpoint, _activeViewpoint, StringComparison.OrdinalIgnoreCase) &&
                    !string.IsNullOrEmpty(c.NodeId))
                {
                    _collapsedNodeIds.Add(c.NodeId);
                }
            }
        }

        private void PersistCollapsedSetForActiveViewpoint()
        {
            if (_persistedLayout == null) return;
            _persistedLayout.CollapsedNodes.RemoveAll(delegate(AccessSavedCollapsedEntry x)
            {
                return x == null || string.Equals(x.Viewpoint, _activeViewpoint, StringComparison.OrdinalIgnoreCase);
            });
            foreach (string id in _collapsedNodeIds)
            {
                _persistedLayout.CollapsedNodes.Add(new AccessSavedCollapsedEntry
                {
                    Viewpoint = _activeViewpoint,
                    NodeId = id
                });
            }
            SavePersistedLayoutToDisk();
        }

        private void ApplySavedViewpointCoordinates()
        {
            if (_persistedLayout == null || _persistedLayout.SavedCoords == null) return;
            for (int i = 0; i < _persistedLayout.SavedCoords.Count; i++)
            {
                AccessSavedNodeCoord sc = _persistedLayout.SavedCoords[i];
                if (sc == null || !string.Equals(sc.Viewpoint, _activeViewpoint, StringComparison.OrdinalIgnoreCase))
                    continue;
                Rect cur;
                if (!string.IsNullOrEmpty(sc.NodeId) && _liveNodeRects.TryGetValue(sc.NodeId, out cur))
                {
                    double w = sc.Width >= 140 ? sc.Width : cur.Width;
                    double h = sc.Height >= 38 ? sc.Height : cur.Height;
                    SetNodePosition(sc.NodeId, new Rect(sc.X, sc.Y, w, h));
                }
            }
        }

        private void SaveDraggedNodeCoordinateForActiveViewpoint(string nodeId, Rect rect)
        {
            if (_persistedLayout == null || string.IsNullOrEmpty(nodeId)) return;
            for (int i = 0; i < _persistedLayout.SavedCoords.Count; i++)
            {
                AccessSavedNodeCoord sc = _persistedLayout.SavedCoords[i];
                if (sc != null &&
                    string.Equals(sc.Viewpoint, _activeViewpoint, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(sc.NodeId, nodeId, StringComparison.OrdinalIgnoreCase))
                {
                    sc.X = rect.Left;
                    sc.Y = rect.Top;
                    sc.Width = rect.Width;
                    sc.Height = rect.Height;
                    return;
                }
            }
            _persistedLayout.SavedCoords.Add(new AccessSavedNodeCoord
            {
                Viewpoint = _activeViewpoint,
                NodeId = nodeId,
                X = rect.Left,
                Y = rect.Top,
                Width = rect.Width,
                Height = rect.Height
            });
        }

        private void SavePersistedLayoutToDisk()
        {
            AccessViewLayoutStore.Save(_persistedLayout, _layoutFilePath);
        }

        public bool IsNodeHiddenByCollapse(string nodeId)
        {
            if (string.IsNullOrEmpty(nodeId)) return false;
            if (_collapsedNodeIds.Contains(nodeId)) return true;
            int guard = 0;
            string cur = nodeId;
            string parent;
            while (guard++ < 32 && _nodeParentMap.TryGetValue(cur, out parent) && !string.IsNullOrEmpty(parent))
            {
                if (_collapsedNodeIds.Contains(parent)) return true;
                cur = parent;
            }
            return false;
        }

        private int CountDescendants(string nodeId)
        {
            List<string> kids;
            if (string.IsNullOrEmpty(nodeId) || !_nodeChildrenMap.TryGetValue(nodeId, out kids) || kids.Count == 0)
                return 0;
            int total = 0;
            for (int i = 0; i < kids.Count; i++)
            {
                total += 1 + CountDescendants(kids[i]);
            }
            return total;
        }

        private void RemoveSubtreeFromCollapsed(string rootId)
        {
            if (string.IsNullOrEmpty(rootId)) return;
            _collapsedNodeIds.Remove(rootId);
            List<string> kids;
            if (_nodeChildrenMap.TryGetValue(rootId, out kids))
            {
                for (int i = 0; i < kids.Count; i++)
                {
                    RemoveSubtreeFromCollapsed(kids[i]);
                }
            }
        }

        public void CollapseNodeLeg(string nodeId)
        {
            if (string.IsNullOrEmpty(nodeId) || !_graphNodeLookup.ContainsKey(nodeId)) return;
            CloseExpandedGraphNodePopup();

            string parentId;
            if (_nodeParentMap.TryGetValue(nodeId, out parentId) && !string.IsNullOrEmpty(parentId))
            {
                _collapsedNodeIds.Add(nodeId);
                _selectedNodeIds.Remove(nodeId);
                PersistCollapsedSetForActiveViewpoint();
                SyncCollapsedVisibility();
                return;
            }

            List<string> kids;
            if (_nodeChildrenMap.TryGetValue(nodeId, out kids) && kids.Count > 0)
            {
                int added = 0;
                for (int i = 0; i < kids.Count; i++)
                {
                    if (_collapsedNodeIds.Add(kids[i])) added++;
                }
                if (added == 0)
                {
                    for (int i = 0; i < kids.Count; i++) RemoveSubtreeFromCollapsed(kids[i]);
                }
                PersistCollapsedSetForActiveViewpoint();
                SyncCollapsedVisibility();
            }
        }

        private void ExpandAllFoldedChildrenOfParent(string parentId)
        {
            List<string> kids;
            if (string.IsNullOrEmpty(parentId) || !_nodeChildrenMap.TryGetValue(parentId, out kids)) return;
            for (int i = 0; i < kids.Count; i++)
            {
                if (_collapsedNodeIds.Contains(kids[i]))
                {
                    RemoveSubtreeFromCollapsed(kids[i]);
                }
            }
            PersistCollapsedSetForActiveViewpoint();
            SyncCollapsedVisibility();
        }

        private void SyncCollapsedVisibility()
        {
            int visible = 0;
            int hidden = 0;
            foreach (KeyValuePair<string, Border> kv in _liveNodeBoxes)
            {
                bool isHid = IsNodeHiddenOrFiltered(kv.Key);
                kv.Value.Visibility = isHid ? Visibility.Collapsed : Visibility.Visible;
                if (IsNodeHiddenByCollapse(kv.Key)) hidden++;
                else if (!isHid) visible++;

                TextBlock callout;
                if (_liveNodeCallouts.TryGetValue(kv.Key, out callout))
                {
                    callout.Visibility = isHid ? Visibility.Collapsed : Visibility.Visible;
                }
            }

            bool useHorizontalPort = (_activeViewpoint == ViewTieredFlow);
            foreach (KeyValuePair<string, PortPlusBadgeInfo> kv in _portPlusBadges)
            {
                string pid = kv.Key;
                PortPlusBadgeInfo info = kv.Value;
                if (IsNodeHiddenOrFiltered(pid))
                {
                    info.Pill.Visibility = Visibility.Collapsed;
                    continue;
                }

                int totalFolded = 0;
                List<string> names = new List<string>();
                List<string> kids;
                if (_nodeChildrenMap.TryGetValue(pid, out kids))
                {
                    for (int i = 0; i < kids.Count; i++)
                    {
                        string kid = kids[i];
                        if (_collapsedNodeIds.Contains(kid))
                        {
                            int subs = CountDescendants(kid);
                            totalFolded += 1 + subs;
                            AccessGraphNode kn;
                            if (_graphNodeLookup.TryGetValue(kid, out kn) && kn != null)
                            {
                                names.Add((kn.Title ?? kid) + (subs > 0 ? (" (+" + subs + ")") : ""));
                            }
                        }
                    }
                }

                if (totalFolded > 0)
                {
                    info.HorizontalPort = useHorizontalPort;
                    info.Label.Text = totalFolded == 1 ? "+" : ("+" + totalFolded);
                    info.Pill.ToolTip = "Tucked (" + totalFolded + "): " + string.Join(", ", names.ToArray()) + "\nClick [+] to expand";
                    info.Pill.Visibility = Visibility.Visible;
                }
                else
                {
                    info.Pill.Visibility = Visibility.Collapsed;
                }
            }

            PositionAllPortPlusBadges();
            UpdateSelectionVisuals();

            if (_mapSubtitleBadge != null && _currentReport != null)
            {
                _mapSubtitleBadge.Text = hidden > 0
                    ? string.Format("{0}/{1} nodes ({2} tucked) · Click glowing [+] port to expand", visible, _currentReport.GraphNodes.Count, hidden)
                    : string.Format("{0} live · {1} nodes · RDP {2} · SSH {3} · Console {4} · Elev {5} · Fail {6}",
                        _currentReport.LiveSessionsCount,
                        _currentReport.GraphNodes.Count,
                        _currentReport.TotalRdpEvents,
                        _currentReport.TotalSshEvents,
                        _currentReport.TotalConsoleEvents,
                        _currentReport.TotalElevationEvents,
                        _currentReport.TotalFailedProbes);
            }
            if (_refreshPopoutCallback != null)
            {
                _refreshPopoutCallback();
            }
        }

        private void PositionAllPortPlusBadges()
        {
            foreach (KeyValuePair<string, PortPlusBadgeInfo> kv in _portPlusBadges)
            {
                PortPlusBadgeInfo info = kv.Value;
                if (info == null || info.Pill == null || info.Pill.Visibility != Visibility.Visible) continue;
                Rect r;
                if (!_liveNodeRects.TryGetValue(kv.Key, out r)) continue;

                double estW = info.Label.Text.Length <= 1 ? 24.0 : (18.0 + (info.Label.Text.Length * 7.2));
                if (info.HorizontalPort)
                {
                    Canvas.SetLeft(info.Pill, Math.Round(r.Right - 6.0));
                    Canvas.SetTop(info.Pill, Math.Round(r.Top + (r.Height * 0.5) - 11.0));
                }
                else
                {
                    Canvas.SetLeft(info.Pill, Math.Round(r.Left + (r.Width * 0.5) - (estW * 0.5)));
                    Canvas.SetTop(info.Pill, Math.Round(r.Bottom - 7.0));
                }
            }
        }

        // =========================================================================
        // NODE & EDGE RENDERING + MULTI-SELECT + FORMATION DRAG
        // =========================================================================
        private static Size MeasureAccessNodeBox(AccessGraphNode n)
        {
            int maxChars = Math.Max((n.Title != null ? n.Title.Length : 8) + 6, n.Subtitle != null ? n.Subtitle.Length : 0);
            if (!string.IsNullOrEmpty(n.Callout) && (n.Callout.Length + 4) > maxChars) maxChars = n.Callout.Length + 4;
            if (!string.IsNullOrEmpty(n.DetailLine1) && n.DetailLine1.Length > maxChars) maxChars = n.DetailLine1.Length;
            if (!string.IsNullOrEmpty(n.DetailLine2) && n.DetailLine2.Length > maxChars) maxChars = n.DetailLine2.Length;

            double w = WidgetTheme.ClampSafe((maxChars * 7.0) + 32.0, 232.0, 318.0);
            int lines = 1;
            if (!string.IsNullOrEmpty(n.Subtitle)) lines++;
            if (!string.IsNullOrEmpty(n.DetailLine1)) lines++;
            if (!string.IsNullOrEmpty(n.DetailLine2)) lines++;

            double calloutExtra = !string.IsNullOrEmpty(n.Callout) ? 12.0 : 0.0;
            double h = 15.0 + calloutExtra + (lines * 14.8);
            return new Size(Math.Round(w), Math.Round(Math.Max(56.0, h)));
        }

        private static void ResolveAccessNodePalette(
            AccessGraphNode node,
            out Brush bg,
            out Brush border,
            out Brush titleFg,
            out Brush subFg,
            out Brush calloutFg)
        {
            // Sleek SecurePC v2.4.3 dark-slate obsidian glass palette with crisp colored accent borders
            titleFg = FrozenBrush(241, 245, 249);
            if (node.IsFailed || node.Kind == "SourceFailed")
            {
                bg = FrozenBrush(36, 13, 21);
                border = BrushFailed;
                subFg = FrozenBrush(253, 164, 175);
                calloutFg = BrushFailed;
            }
            else if (node.Kind == "PrivAdmin" || node.Tier == 3)
            {
                bg = FrozenBrush(28, 22, 11);
                border = BrushElevation;
                subFg = FrozenBrush(253, 224, 71);
                calloutFg = BrushElevation;
            }
            else if (node.Kind == "Account" || node.Tier == 2)
            {
                bg = FrozenBrush(26, 20, 13);
                border = BrushAccount;
                subFg = FrozenBrush(252, 211, 77);
                calloutFg = BrushAccount;
            }
            else if (node.Kind == "VectorSsh" || node.Kind == "SourceSsh")
            {
                bg = FrozenBrush(12, 27, 23);
                border = BrushSsh;
                subFg = FrozenBrush(110, 231, 183);
                calloutFg = BrushSsh;
            }
            else if (node.Kind == "VectorLocalApi" || node.Kind == "SourceLocalApi")
            {
                Brush apiAccent = FrozenBrush(192, 132, 252);
                bg = FrozenBrush(24, 15, 36);
                border = apiAccent;
                subFg = FrozenBrush(216, 180, 254);
                calloutFg = apiAccent;
            }
            else if (node.Kind == "VectorConsole" || node.Kind == "SourceConsole")
            {
                bg = FrozenBrush(20, 16, 36);
                border = BrushConsole;
                subFg = FrozenBrush(196, 181, 253);
                calloutFg = BrushConsole;
            }
            else
            {
                bg = FrozenBrush(13, 24, 38);
                border = BrushRdp;
                subFg = FrozenBrush(125, 211, 252);
                calloutFg = BrushRdp;
            }
        }

        private void DrawAccessNodeCard(AccessGraphNode node, Rect rect)
        {
            Brush bg, border, titleFg, subFg, calloutFg;
            ResolveAccessNodePalette(node, out bg, out border, out titleFg, out subFg, out calloutFg);
            Brush detailFg = FrozenBrush(168, 184, 202);
            double normThick = node.IsLive ? 1.9 : 1.4;

            _liveNodeNormalBorders[node.Id] = border;
            _liveNodeNormalThickness[node.Id] = normThick;

            Border box = new Border
            {
                Width = rect.Width,
                Height = rect.Height,
                Background = bg,
                BorderBrush = border,
                BorderThickness = new Thickness(normThick),
                CornerRadius = new CornerRadius(6),
                ClipToBounds = true,
                Cursor = Cursors.Hand,
                ToolTip = "Right-click -> Analyze Process, Service, Registry & Binary (Traffic Analysis) · Click to select/inspect · Drag saves position for " + _activeViewpoint
            };

            bool isPointerDown = false;
            bool hasDragged = false;
            bool wasAlreadySingleSelected = false;
            Point downViewportPt = new Point();
            Point dragStartWorldPt = new Point();
            Dictionary<string, Rect> groupStartRects = new Dictionary<string, Rect>(StringComparer.OrdinalIgnoreCase);
            string capturedId = node.Id;
            AccessGraphNode capturedNode = node;
            Brush normalBorder = border;

            box.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
                bool ctrlHeld = (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control;
                bool shiftHeld = (Keyboard.Modifiers & ModifierKeys.Shift) == ModifierKeys.Shift;

                if (e.ClickCount == 2)
                {
                    isPointerDown = false;
                    ShowExpandedNodePopup(capturedNode, bg, normalBorder, subFg, calloutFg);
                    return;
                }

                if (ctrlHeld || shiftHeld)
                {
                    if (_selectedNodeIds.Contains(capturedId))
                    {
                        _selectedNodeIds.Remove(capturedId);
                    }
                    else
                    {
                        _selectedNodeIds.Add(capturedId);
                        _primarySelectedNodeId = capturedId;
                    }
                    UpdateSelectionVisuals();
                    return;
                }

                wasAlreadySingleSelected = (_selectedNodeIds.Count == 1 && _selectedNodeIds.Contains(capturedId));
                if (!_selectedNodeIds.Contains(capturedId))
                {
                    _selectedNodeIds.Clear();
                    _selectedNodeIds.Add(capturedId);
                    _primarySelectedNodeId = capturedId;
                    UpdateSelectionVisuals();
                }
                else
                {
                    _primarySelectedNodeId = capturedId;
                }

                isPointerDown = true;
                hasDragged = false;
                downViewportPt = e.GetPosition(_camera.ViewportHost);
                dragStartWorldPt = _camera.ScreenToWorld(downViewportPt);

                groupStartRects.Clear();
                foreach (string selId in _selectedNodeIds)
                {
                    Rect sr;
                    if (_liveNodeRects.TryGetValue(selId, out sr))
                    {
                        groupStartRects[selId] = sr;
                    }
                }
                if (!groupStartRects.ContainsKey(capturedId))
                {
                    groupStartRects[capturedId] = _liveNodeRects[capturedId];
                }
                Panel.SetZIndex(box, 95);
                box.CaptureMouse();
            };

            box.MouseMove += delegate(object s, MouseEventArgs e)
            {
                if (!isPointerDown) return;
                Point curVpPt = e.GetPosition(_camera.ViewportHost);
                if (!hasDragged)
                {
                    if ((curVpPt - downViewportPt).Length < 5.0) return;
                    hasDragged = true;
                    _camera.AutoFit = false;
                    box.Cursor = Cursors.SizeAll;
                }

                Point curWorld = _camera.ScreenToWorld(curVpPt);
                double rawDx = curWorld.X - dragStartWorldPt.X;
                double rawDy = curWorld.Y - dragStartWorldPt.Y;

                Rect anchorStart = groupStartRects[capturedId];
                double snappedLeft, snappedTop;
                double? guideX, guideY;
                ComputeMagneticSnap(
                    capturedId,
                    new Rect(anchorStart.Left + rawDx, anchorStart.Top + rawDy, anchorStart.Width, anchorStart.Height),
                    out snappedLeft,
                    out snappedTop,
                    out guideX,
                    out guideY);

                double finalDx = snappedLeft - anchorStart.Left;
                double finalDy = snappedTop - anchorStart.Top;

                foreach (KeyValuePair<string, Rect> kv in groupStartRects)
                {
                    Rect sr = kv.Value;
                    SetNodePosition(kv.Key, new Rect(Math.Round(sr.Left + finalDx), Math.Round(sr.Top + finalDy), sr.Width, sr.Height));
                }

                _camera.ShowSnapGuides(guideX, guideY, ComputeVisibleWorldBounds());
                PositionAllPortPlusBadges();
                RedrawEdges(_currentReport);
            };

            box.MouseLeftButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                if (!isPointerDown) return;
                isPointerDown = false;
                box.ReleaseMouseCapture();
                _camera.HideSnapGuides();
                box.Cursor = Cursors.Hand;
                Panel.SetZIndex(box, 20);
                e.Handled = true;

                if (hasDragged)
                {
                    foreach (string movedId in groupStartRects.Keys)
                    {
                        Rect curR;
                        if (_liveNodeRects.TryGetValue(movedId, out curR))
                        {
                            SaveDraggedNodeCoordinateForActiveViewpoint(movedId, curR);
                        }
                    }
                    SavePersistedLayoutToDisk();
                    if (_refreshPopoutCallback != null) _refreshPopoutCallback();
                }
                else if (wasAlreadySingleSelected && !_camera.MarqueeModeEnabled)
                {
                    ShowExpandedNodePopup(capturedNode, bg, normalBorder, subFg, calloutFg);
                }
            };

            box.MouseRightButtonDown += delegate(object s, MouseButtonEventArgs e) { e.Handled = true; };
            box.MouseRightButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
                OpenNodeContextMenu(capturedNode, box);
            };

            Grid inner = new Grid { Margin = new Thickness(10, 5, 8, 5), ClipToBounds = true };
            inner.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            inner.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Grid topHdr = new Grid();
            topHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            topHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            topHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel hdrTextCol = new StackPanel();
            if (!string.IsNullOrEmpty(node.Callout))
            {
                hdrTextCol.Children.Add(WidgetTheme.MakeSingleLineText(
                    node.Callout.ToUpperInvariant(),
                    8.5,
                    FontWeights.Bold,
                    calloutFg,
                    WidgetTheme.FontMono));
            }
            TextBlock tTitle = WidgetTheme.MakeSingleLineText(node.Title ?? "—", 11.4, FontWeights.Bold, titleFg, WidgetTheme.FontMono);
            hdrTextCol.Children.Add(tTitle);
            SetColumn(hdrTextCol, 0);
            topHdr.Children.Add(hdrTextCol);

            if (node.IsLive)
            {
                Border liveBadge = new Border
                {
                    Background = FrozenAlphaBrush(40, 0, 224, 112),
                    BorderBrush = WidgetTheme.BrushEmerald,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(6),
                    Padding = new Thickness(5, 0.5, 5, 0.5),
                    Margin = new Thickness(4, 0, 0, 0),
                    VerticalAlignment = VerticalAlignment.Top,
                    Child = WidgetTheme.MakeSingleLineText("● LIVE", 8.5, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono)
                };
                SetColumn(liveBadge, 1);
                topHdr.Children.Add(liveBadge);
                _livePulseBadges.Add(liveBadge);
            }

            TextBlock collapseGlyph = new TextBlock
            {
                Text = "−",
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.0,
                FontWeight = FontWeights.Bold,
                Foreground = WidgetTheme.BrushTextSecondary,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, -1, 0, 0)
            };
            Border collapseBtn = new Border
            {
                Width = 18,
                Height = 16,
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(3.5),
                Margin = new Thickness(5, 0, 0, 0),
                VerticalAlignment = VerticalAlignment.Top,
                Cursor = Cursors.Hand,
                ToolTip = "Collapse into glowing [+] connector port",
                Child = collapseGlyph
            };
            collapseBtn.MouseEnter += delegate { collapseBtn.BorderBrush = normalBorder; collapseGlyph.Foreground = Brushes.White; };
            collapseBtn.MouseLeave += delegate { collapseBtn.BorderBrush = WidgetTheme.BrushBorder; collapseGlyph.Foreground = WidgetTheme.BrushTextSecondary; };
            collapseBtn.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
                CollapseNodeLeg(capturedId);
            };
            collapseBtn.MouseLeftButtonUp += delegate(object s, MouseButtonEventArgs e) { e.Handled = true; };
            SetColumn(collapseBtn, 2);
            topHdr.Children.Add(collapseBtn);

            SetRow(topHdr, 0);
            inner.Children.Add(topHdr);

            StackPanel details = new StackPanel { Margin = new Thickness(0, 1.5, 2, 0) };
            if (!string.IsNullOrEmpty(node.Subtitle))
            {
                details.Children.Add(WidgetTheme.MakeSingleLineText(node.Subtitle, 10.2, FontWeights.SemiBold, subFg, WidgetTheme.FontUi));
            }
            if (!string.IsNullOrEmpty(node.DetailLine1))
            {
                details.Children.Add(WidgetTheme.MakeSingleLineText(node.DetailLine1, 9.8, FontWeights.Normal, detailFg, WidgetTheme.FontMono));
            }
            if (!string.IsNullOrEmpty(node.DetailLine2))
            {
                details.Children.Add(WidgetTheme.MakeSingleLineText(node.DetailLine2, 9.8, FontWeights.Normal, node.IsLive ? WidgetTheme.BrushEmerald : FrozenBrush(142, 160, 180), WidgetTheme.FontMono));
            }
            SetRow(details, 1);
            inner.Children.Add(details);

            box.Child = inner;
            Canvas.SetLeft(box, rect.Left);
            Canvas.SetTop(box, rect.Top);
            Panel.SetZIndex(box, 20);
            _camera.NodeLayer.Children.Add(box);
            _liveNodeBoxes[node.Id] = box;

            // Glowing Gold "+" / "+N" Port Re-Expand Badge
            TextBlock plusTxt = WidgetTheme.MakeSingleLineText("+", 11.2, FontWeights.Bold, BrushGoldSelect, WidgetTheme.FontMono);
            plusTxt.HorizontalAlignment = HorizontalAlignment.Center;
            Border innerGold = new Border
            {
                Background = BrushGoldPortFill,
                BorderBrush = BrushGoldSelect,
                BorderThickness = new Thickness(1.6),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(7, 1, 7, 1.5),
                MinWidth = 22,
                Child = plusTxt
            };
            Border outerGlow = new Border
            {
                Background = BrushGoldGlowRing,
                CornerRadius = new CornerRadius(12),
                Padding = new Thickness(2.2),
                Visibility = Visibility.Collapsed,
                Cursor = Cursors.Hand,
                Child = innerGold
            };
            outerGlow.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
                ExpandAllFoldedChildrenOfParent(capturedId);
            };
            outerGlow.MouseLeftButtonUp += delegate(object s, MouseButtonEventArgs e) { e.Handled = true; };
            Panel.SetZIndex(outerGlow, 85);
            _camera.NodeLayer.Children.Add(outerGlow);
            _portPlusBadges[node.Id] = new PortPlusBadgeInfo
            {
                Pill = outerGlow,
                Label = plusTxt,
                HorizontalPort = (_activeViewpoint == ViewTieredFlow)
            };
        }

        private void SetNodePosition(string nodeId, Rect r)
        {
            _liveNodeRects[nodeId] = r;
            Border box;
            if (_liveNodeBoxes.TryGetValue(nodeId, out box))
            {
                Canvas.SetLeft(box, r.Left);
                Canvas.SetTop(box, r.Top);
            }
            TextBlock callout;
            if (_liveNodeCallouts.TryGetValue(nodeId, out callout))
            {
                Canvas.SetLeft(callout, r.Left + 4);
                Canvas.SetTop(callout, r.Top - 14);
            }
        }

        private void RedrawEdges(AccessTopologyReport rep)
        {
            if (_camera == null) return;
            HashSet<string> focusSet = (_isolateSelectedSubgraph && _selectedNodeIds.Count > 0)
                ? BuildIsolatedNodeSet()
                : null;
            DrawAccessEdgesOnCanvas(_camera.EdgeLayer, rep, _liveNodeRects, _activeViewpoint, focusSet);
        }

        private void DrawAccessEdgesOnCanvas(
            Canvas edgeLayer,
            AccessTopologyReport rep,
            Dictionary<string, Rect> nodeRects,
            string viewpoint,
            HashSet<string> isolateFocusSet)
        {
            edgeLayer.Children.Clear();
            if (rep == null || rep.GraphEdges == null) return;

            for (int i = 0; i < rep.GraphEdges.Count; i++)
            {
                AccessGraphEdge edge = rep.GraphEdges[i];
                if (edge == null || IsNodeHiddenOrFiltered(edge.FromId) || IsNodeHiddenOrFiltered(edge.ToId))
                    continue;
                Rect fromR, toR;
                if (!nodeRects.TryGetValue(edge.FromId, out fromR) || !nodeRects.TryGetValue(edge.ToId, out toR))
                    continue;

                double opacity = (isolateFocusSet == null || (isolateFocusSet.Contains(edge.FromId) && isolateFocusSet.Contains(edge.ToId)))
                    ? 1.0
                    : 0.18;

                Brush stroke = BrushRdp;
                if (edge.IsFailed || edge.VectorKind == "Failed") stroke = BrushFailed;
                else if (edge.VectorKind == "SSH") stroke = BrushSsh;
                else if (edge.VectorKind == "Console") stroke = BrushConsole;
                else if (edge.VectorKind == "Elevation") stroke = BrushElevation;

                Point fromC = new Point(fromR.Left + (fromR.Width * 0.5), fromR.Top + (fromR.Height * 0.5));
                Point toC = new Point(toR.Left + (toR.Width * 0.5), toR.Top + (toR.Height * 0.5));

                bool horizontalMode = (viewpoint == ViewTieredFlow) ||
                    (viewpoint == ViewHostCoreOrbit && Math.Abs(toC.X - fromC.X) > Math.Abs(toC.Y - fromC.Y) * 1.15);

                Point startPt, endPt, c1, c2;
                if (horizontalMode)
                {
                    bool goRight = toC.X >= fromC.X;
                    startPt = new Point(goRight ? fromR.Right : fromR.Left, fromC.Y);
                    endPt = new Point(goRight ? toR.Left : toR.Right, toC.Y);
                    double ctrl = Math.Max(34.0, Math.Abs(endPt.X - startPt.X) * 0.44);
                    c1 = new Point(startPt.X + (goRight ? ctrl : -ctrl), startPt.Y);
                    c2 = new Point(endPt.X + (goRight ? -ctrl : ctrl), endPt.Y);
                }
                else
                {
                    bool goDown = toC.Y >= fromC.Y;
                    startPt = new Point(fromC.X, goDown ? fromR.Bottom : fromR.Top);
                    endPt = new Point(toC.X, goDown ? toR.Top : toR.Bottom);
                    double ctrl = Math.Max(28.0, Math.Abs(endPt.Y - startPt.Y) * 0.46);
                    c1 = new Point(startPt.X, startPt.Y + (goDown ? ctrl : -ctrl));
                    c2 = new Point(endPt.X, endPt.Y + (goDown ? -ctrl : ctrl));
                }

                PathFigure fig = new PathFigure { StartPoint = startPt, IsClosed = false };
                fig.Segments.Add(new BezierSegment(c1, c2, endPt, true));
                PathGeometry geom = new PathGeometry();
                geom.Figures.Add(fig);

                System.Windows.Shapes.Path curve = new System.Windows.Shapes.Path
                {
                    Data = geom,
                    Stroke = stroke,
                    StrokeThickness = edge.IsLive ? 2.4 : 1.85,
                    Opacity = opacity
                };
                if (edge.IsFailed)
                {
                    curve.StrokeDashArray = new DoubleCollection(new double[] { 4.5, 3.0 });
                }
                edgeLayer.Children.Add(curve);

                Vector tipDir = endPt - c2;
                if (tipDir.Length < 0.5) tipDir = endPt - startPt;
                DrawArrowheadOn(edgeLayer, endPt, tipDir, stroke, opacity);

                if (!string.IsNullOrEmpty(edge.Label))
                {
                    Point mid = EvalCubicBezier(startPt, c1, c2, endPt, 0.50);
                    DrawEdgePillOn(edgeLayer, mid, edge.Label, edge.IsLive ? WidgetTheme.BrushEmerald : stroke, opacity);
                }
            }
        }

        // =========================================================================
        // SELECTION, FORMATION SNAP, CONTEXT MENU & POP-OUT WINDOW
        // =========================================================================
        private void ToggleMarqueeSelectMode()
        {
            if (_camera == null) return;
            _camera.MarqueeModeEnabled = !_camera.MarqueeModeEnabled;
            Button styled = _camera.MarqueeModeEnabled
                ? WidgetTheme.MakeTacticalButton("⬚ Select", BrushGoldSelect, FrozenAlphaBrush(42, 250, 204, 21), BrushGoldSelect, new Thickness(8, 2, 8, 2))
                : WidgetTheme.MakeTacticalButton("⬚ Select", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            _marqueeToggleBtn.Template = styled.Template;
            _marqueeToggleBtn.Foreground = _camera.MarqueeModeEnabled ? BrushGoldSelect : WidgetTheme.BrushTextSecondary;
        }

        private void OnMarqueeSelectionCompleted(Rect worldRect, bool additive)
        {
            if (!additive)
            {
                _selectedNodeIds.Clear();
                _primarySelectedNodeId = null;
            }
            foreach (KeyValuePair<string, Rect> kv in _liveNodeRects)
            {
                if (IsNodeHiddenByCollapse(kv.Key)) continue;
                if (worldRect.IntersectsWith(kv.Value))
                {
                    _selectedNodeIds.Add(kv.Key);
                    if (string.IsNullOrEmpty(_primarySelectedNodeId)) _primarySelectedNodeId = kv.Key;
                }
            }
            UpdateSelectionVisuals();
        }

        private void OnEmptyCanvasClicked()
        {
            if (_selectedNodeIds.Count > 0 || _isolateSelectedSubgraph)
            {
                ClearNodeSelection();
            }
        }

        private void ClearNodeSelection()
        {
            _selectedNodeIds.Clear();
            _primarySelectedNodeId = null;
            _isolateSelectedSubgraph = false;
            UpdateSelectionVisuals();
        }

        private void InspectPrimarySelectedNode()
        {
            string id = _primarySelectedNodeId;
            if (string.IsNullOrEmpty(id))
            {
                foreach (string s in _selectedNodeIds) { id = s; break; }
            }
            AccessGraphNode n;
            if (!string.IsNullOrEmpty(id) && _graphNodeLookup.TryGetValue(id, out n))
            {
                Brush bg, bd, tfg, sfg, cfg;
                ResolveAccessNodePalette(n, out bg, out bd, out tfg, out sfg, out cfg);
                ShowExpandedNodePopup(n, bg, bd, sfg, cfg);
            }
        }

        private void AlignSelectedNodesRow()
        {
            if (_selectedNodeIds.Count < 2) return;
            _camera.AutoFit = false;
            double minY = double.MaxValue;
            foreach (string id in _selectedNodeIds)
            {
                Rect r;
                if (_liveNodeRects.TryGetValue(id, out r) && r.Top < minY) minY = r.Top;
            }
            if (minY == double.MaxValue) return;
            foreach (string id in _selectedNodeIds)
            {
                Rect r;
                if (_liveNodeRects.TryGetValue(id, out r))
                {
                    Rect next = new Rect(r.Left, Math.Round(minY), r.Width, r.Height);
                    SetNodePosition(id, next);
                    SaveDraggedNodeCoordinateForActiveViewpoint(id, next);
                }
            }
            SavePersistedLayoutToDisk();
            PositionAllPortPlusBadges();
            RedrawEdges(_currentReport);
            if (_refreshPopoutCallback != null) _refreshPopoutCallback();
        }

        private void AlignSelectedNodesColumn()
        {
            if (_selectedNodeIds.Count < 2) return;
            _camera.AutoFit = false;
            double minX = double.MaxValue;
            foreach (string id in _selectedNodeIds)
            {
                Rect r;
                if (_liveNodeRects.TryGetValue(id, out r) && r.Left < minX) minX = r.Left;
            }
            if (minX == double.MaxValue) return;
            foreach (string id in _selectedNodeIds)
            {
                Rect r;
                if (_liveNodeRects.TryGetValue(id, out r))
                {
                    Rect next = new Rect(Math.Round(minX), r.Top, r.Width, r.Height);
                    SetNodePosition(id, next);
                    SaveDraggedNodeCoordinateForActiveViewpoint(id, next);
                }
            }
            SavePersistedLayoutToDisk();
            PositionAllPortPlusBadges();
            RedrawEdges(_currentReport);
            if (_refreshPopoutCallback != null) _refreshPopoutCallback();
        }

        private void CollapseSelectedNodes()
        {
            if (_selectedNodeIds.Count == 0) return;
            List<string> copy = new List<string>(_selectedNodeIds);
            ClearNodeSelection();
            for (int i = 0; i < copy.Count; i++) CollapseNodeLeg(copy[i]);
        }

        private HashSet<string> BuildIsolatedNodeSet()
        {
            HashSet<string> set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string sel in _selectedNodeIds)
            {
                set.Add(sel);
                string cur = sel;
                string p;
                int guard = 0;
                while (guard++ < 32 && _nodeParentMap.TryGetValue(cur, out p) && !string.IsNullOrEmpty(p))
                {
                    set.Add(p);
                    cur = p;
                }
                AddDescendantsToSet(sel, set);
            }
            if (_currentReport != null && _currentReport.GraphEdges != null)
            {
                for (int i = 0; i < _currentReport.GraphEdges.Count; i++)
                {
                    AccessGraphEdge e = _currentReport.GraphEdges[i];
                    if (e == null) continue;
                    if (_selectedNodeIds.Contains(e.FromId)) set.Add(e.ToId);
                    if (_selectedNodeIds.Contains(e.ToId)) set.Add(e.FromId);
                }
            }
            return set;
        }

        private void AddDescendantsToSet(string rootId, HashSet<string> target)
        {
            List<string> kids;
            if (_nodeChildrenMap.TryGetValue(rootId, out kids))
            {
                for (int i = 0; i < kids.Count; i++)
                {
                    if (target.Add(kids[i])) AddDescendantsToSet(kids[i], target);
                }
            }
        }

        private void UpdateSelectionVisuals()
        {
            int count = _selectedNodeIds.Count;
            if (_selectionBarBorder != null)
            {
                if (count > 0)
                {
                    _selectionCountText.Text = count == 1 ? "1 selected" : (count + " selected");
                    _alignRowBtn.Visibility = count >= 2 ? Visibility.Visible : Visibility.Collapsed;
                    _alignColBtn.Visibility = count >= 2 ? Visibility.Visible : Visibility.Collapsed;
                    Button isoStyle = _isolateSelectedSubgraph
                        ? WidgetTheme.MakeTacticalButton("Isolate ●", BrushGoldSelect, FrozenAlphaBrush(44, 250, 204, 21), BrushGoldSelect, new Thickness(7, 2, 7, 2))
                        : WidgetTheme.MakeTacticalButton("Isolate", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(7, 2, 7, 2));
                    _isolateSelectionBtn.Template = isoStyle.Template;
                    _isolateSelectionBtn.Foreground = _isolateSelectedSubgraph ? BrushGoldSelect : WidgetTheme.BrushCyan;
                    _selectionBarBorder.Visibility = Visibility.Visible;
                }
                else
                {
                    _isolateSelectedSubgraph = false;
                    _selectionBarBorder.Visibility = Visibility.Collapsed;
                }
            }

            HashSet<string> focusSet = (_isolateSelectedSubgraph && count > 0) ? BuildIsolatedNodeSet() : null;
            foreach (KeyValuePair<string, Border> kv in _liveNodeBoxes)
            {
                string nid = kv.Key;
                Border box = kv.Value;
                if (_selectedNodeIds.Contains(nid))
                {
                    box.BorderBrush = BrushGoldSelect;
                    box.BorderThickness = new Thickness(2.4);
                }
                else
                {
                    Brush nb;
                    if (_liveNodeNormalBorders.TryGetValue(nid, out nb)) box.BorderBrush = nb;
                    double nt;
                    if (_liveNodeNormalThickness.TryGetValue(nid, out nt)) box.BorderThickness = new Thickness(nt);
                }

                double op = (focusSet == null || focusSet.Contains(nid)) ? 1.0 : 0.22;
                box.Opacity = op;
                TextBlock callout;
                if (_liveNodeCallouts.TryGetValue(nid, out callout)) callout.Opacity = op;
            }

            if (_currentReport != null)
            {
                RedrawEdges(_currentReport);
            }
        }

        private void ComputeMagneticSnap(
            string anchorId,
            Rect candidate,
            out double snappedLeft,
            out double snappedTop,
            out double? guideX,
            out double? guideY)
        {
            snappedLeft = candidate.Left;
            snappedTop = candidate.Top;
            guideX = null;
            guideY = null;

            double bestDx = MagneticSnapPx + 0.5;
            double bestDy = MagneticSnapPx + 0.5;
            double candCx = candidate.Left + (candidate.Width * 0.5);
            double candCy = candidate.Top + (candidate.Height * 0.5);

            foreach (KeyValuePair<string, Rect> kv in _liveNodeRects)
            {
                if (string.Equals(kv.Key, anchorId, StringComparison.OrdinalIgnoreCase)) continue;
                if (_selectedNodeIds.Contains(kv.Key)) continue;
                if (IsNodeHiddenByCollapse(kv.Key)) continue;

                Rect o = kv.Value;
                double oCx = o.Left + (o.Width * 0.5);
                double oCy = o.Top + (o.Height * 0.5);

                double dL = Math.Abs(candidate.Left - o.Left);
                if (dL <= MagneticSnapPx && dL < bestDx) { bestDx = dL; snappedLeft = o.Left; guideX = o.Left; }
                double dCx = Math.Abs(candCx - oCx);
                if (dCx <= MagneticSnapPx && dCx < bestDx) { bestDx = dCx; snappedLeft = oCx - (candidate.Width * 0.5); guideX = oCx; }

                double dT = Math.Abs(candidate.Top - o.Top);
                if (dT <= MagneticSnapPx && dT < bestDy) { bestDy = dT; snappedTop = o.Top; guideY = o.Top; }
                double dCy = Math.Abs(candCy - oCy);
                if (dCy <= MagneticSnapPx && dCy < bestDy) { bestDy = dCy; snappedTop = oCy - (candidate.Height * 0.5); guideY = oCy; }
            }
        }

        private Rect ComputeVisibleWorldBounds()
        {
            double minX = double.MaxValue, minY = double.MaxValue, maxX = double.MinValue, maxY = double.MinValue;
            int count = 0;

            foreach (KeyValuePair<string, Rect> kv in _liveNodeRects)
            {
                if (IsNodeHiddenOrFiltered(kv.Key)) continue;
                count++;
                Rect r = kv.Value;
                double top = r.Top - 6.0;
                if (r.Left < minX) minX = r.Left;
                if (top < minY) minY = top;
                if (r.Right > maxX) maxX = r.Right;
                if (r.Bottom + 14.0 > maxY) maxY = r.Bottom + 14.0;
            }

            if (_activeViewpoint == ViewHostCoreOrbit && count > 0)
            {
                minX = Math.Min(minX, 120.0);
                minY = Math.Min(minY, 24.0);
                maxX = Math.Max(maxX, 1320.0);
                maxY = Math.Max(maxY, 975.0);
            }
            else if (_activeViewpoint == ViewTieredFlow && count > 0)
            {
                minY = Math.Min(minY, 4.0);
            }

            if (count == 0 || minX >= maxX || minY >= maxY)
            {
                return new Rect(0, 0, 960, 420);
            }
            return new Rect(minX, minY, Math.Max(220.0, maxX - minX), Math.Max(140.0, maxY - minY));
        }

        private void OpenNodeContextMenu(AccessGraphNode node, UIElement target)
        {
            OpenNodeContextMenu(node, target, null);
        }

        private void OpenNodeContextMenu(AccessGraphNode node, UIElement target, LiveMapPopoutWindow hostPopout)
        {
            if (node == null) return;
            ContextMenu cm = WidgetTheme.MakeBlueTeamContextMenu();

            Brush bg, bd, tfg, sfg, cfg;
            ResolveAccessNodePalette(node, out bg, out bd, out tfg, out sfg, out cfg);

            string procTag = !string.IsNullOrEmpty(node.CallerProcessName)
                ? (" [" + node.CallerProcessName + (node.CallerPid > 0 ? (" PID " + node.CallerPid) : "") + "]")
                : "";
            cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                "Analyze Process, Service, Registry & Binary (Traffic Analysis)" + procTag,
                WidgetTheme.BrushEmerald,
                true,
                delegate
                {
                    PivotToProcessForensics(node.CallerPid, node.CallerProcessName, node.CallerProcessPath, node.Kind);
                }));
            cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Inspect Full Access Card Dossier", WidgetTheme.BrushCyan, true, delegate
            {
                if (hostPopout != null && hostPopout.IsLoaded)
                {
                    OpenAccessNodeModalInPopout(hostPopout, node);
                }
                else
                {
                    ShowExpandedNodePopup(node, bg, bd, sfg, cfg);
                }
            }));
            cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Source / Binary / Account IOCs", WidgetTheme.BrushTextPrimary, true, delegate
            {
                string summary = (node.Title ?? "") +
                    (!string.IsNullOrEmpty(node.CallerProcessPath) ? (" | Binary: " + node.CallerProcessPath) : (!string.IsNullOrEmpty(node.CallerProcessName) ? (" | Binary: " + node.CallerProcessName) : "")) +
                    (!string.IsNullOrEmpty(node.AssociatedService) ? (" | Service: " + node.AssociatedService) : "") +
                    (!string.IsNullOrEmpty(node.AccountName) ? (" | Account: " + node.AccountName) : "");
                Clipboard.SetText(summary);
                if (_setFooterNotice != null) _setFooterNotice("Copied access card IOCs to clipboard.");
            }));

            cm.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());

            cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Collapse This Card / Downstream Branch", WidgetTheme.BrushAmberBright, true, delegate
            {
                CollapseNodeLeg(node.Id);
            }));

            if (_collapsedNodeIds.Count > 0)
            {
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Expand All Tucked Cards", WidgetTheme.BrushEmerald, true, delegate
                {
                    _collapsedNodeIds.Clear();
                    PersistCollapsedSetForActiveViewpoint();
                    SyncCollapsedVisibility();
                }));
            }

            cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Reset Saved Card Positions (" + _activeViewpoint + ")", WidgetTheme.BrushTextSecondary, true, delegate
            {
                _persistedLayout.SavedCoords.RemoveAll(delegate(AccessSavedNodeCoord c)
                {
                    return c == null || string.Equals(c.Viewpoint, _activeViewpoint, StringComparison.OrdinalIgnoreCase);
                });
                SavePersistedLayoutToDisk();
                _camera.AutoFit = true;
                if (_currentReport != null) RenderAccessTopologyGraph(_currentReport);
                _camera.FitToBounds(true);
            }));

            cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Reset Map to Default (Tiered Flow & Auto-Fit)", WidgetTheme.BrushAmberBright, true, delegate
            {
                ResetMapToDefault();
            }));

            cm.PlacementTarget = target;
            cm.Placement = PlacementMode.Bottom;
            cm.IsOpen = true;
        }

        public bool SimulatePopoutDragFirstNodeForVerification(double dx, double dy)
        {
            if (_activePopoutWin == null || !_activePopoutWin.IsLoaded || _lastPopoutInteractiveNodeCount <= 0)
                return false;
            foreach (KeyValuePair<string, Rect> kv in new List<KeyValuePair<string, Rect>>(_liveNodeRects))
            {
                if (string.Equals(kv.Key, "__empty__", StringComparison.OrdinalIgnoreCase)) continue;
                if (IsNodeHiddenOrFiltered(kv.Key)) continue;
                Rect r = kv.Value;
                Rect moved = new Rect(Math.Round(r.Left + dx), Math.Round(r.Top + dy), r.Width, r.Height);
                SetNodePosition(kv.Key, moved);
                SaveDraggedNodeCoordinateForActiveViewpoint(kv.Key, moved);
                SavePersistedLayoutToDisk();
                PositionAllPortPlusBadges();
                if (_currentReport != null) RedrawEdges(_currentReport);
                if (_refreshPopoutCallback != null) _refreshPopoutCallback();
                return true;
            }
            return false;
        }

        public LiveMapPopoutWindow OpenPopoutMapWindow()
        {
            if (_activePopoutWin != null && _activePopoutWin.IsLoaded)
            {
                _activePopoutWin.Activate();
                return _activePopoutWin;
            }

            Button popZoomBtn = WidgetTheme.MakeTacticalButton("100%", WidgetTheme.BrushCyan, WidgetTheme.BrushInputBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            popZoomBtn.MinHeight = 22;

            Dictionary<string, Rect> popRects = new Dictionary<string, Rect>(StringComparer.OrdinalIgnoreCase);
            Action syncPop = null;

            MapViewportCamera popCam = null;
            popCam = new MapViewportCamera(
                delegate
                {
                    double minX = double.MaxValue, minY = double.MaxValue, maxX = double.MinValue, maxY = double.MinValue;
                    int cnt = 0;
                    foreach (KeyValuePair<string, Rect> kv in popRects)
                    {
                        if (IsNodeHiddenOrFiltered(kv.Key)) continue;
                        cnt++;
                        Rect r = kv.Value;
                        if (r.Left < minX) minX = r.Left;
                        if (r.Top - 20.0 < minY) minY = r.Top - 20.0;
                        if (r.Right > maxX) maxX = r.Right;
                        if (r.Bottom + 20.0 > maxY) maxY = r.Bottom + 20.0;
                    }
                    if (_activeViewpoint == ViewHostCoreOrbit && cnt > 0)
                    {
                        minX = Math.Min(minX, 120.0);
                        minY = Math.Min(minY, 24.0);
                        maxX = Math.Max(maxX, 1320.0);
                        maxY = Math.Max(maxY, 975.0);
                    }
                    else if (_activeViewpoint == ViewTieredFlow && cnt > 0)
                    {
                        minY = Math.Min(minY, 4.0);
                    }
                    if (cnt == 0 || minX >= maxX) return new Rect(0, 0, 960, 420);
                    return new Rect(minX, minY, Math.Max(220.0, maxX - minX), Math.Max(140.0, maxY - minY));
                },
                delegate(Rect worldBox, bool additive)
                {
                    OnMarqueeSelectionCompleted(worldBox, additive);
                    if (syncPop != null) syncPop();
                },
                delegate
                {
                    OnEmptyCanvasClicked();
                    if (syncPop != null) syncPop();
                },
                delegate { if (popCam != null) popCam.FitToBounds(true); });
            popCam.BindZoomReadoutButton(popZoomBtn);

            StackPanel hdrCtrls = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            // Viewpoint switcher pills directly inside the Full Screen header (synced active highlight!)
            Button pTierBtn = WidgetTheme.MakeTacticalButton("⇄ Tiered", BrushGoldSelect, FrozenAlphaBrush(40, 250, 204, 21), BrushGoldSelect, new Thickness(7, 2, 7, 2));
            pTierBtn.MinHeight = 22;
            pTierBtn.Margin = new Thickness(0, 0, 3, 0);
            pTierBtn.Click += delegate { popCam.AutoFit = true; SwitchViewpoint(ViewTieredFlow); popCam.FitToBounds(true); };
            hdrCtrls.Children.Add(pTierBtn);

            Button pWaterBtn = WidgetTheme.MakeTacticalButton("⇣ Waterfall", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            pWaterBtn.MinHeight = 22;
            pWaterBtn.Margin = new Thickness(0, 0, 3, 0);
            pWaterBtn.Click += delegate { popCam.AutoFit = true; SwitchViewpoint(ViewWaterfall); popCam.FitToBounds(true); };
            hdrCtrls.Children.Add(pWaterBtn);

            Button pOrbitBtn = WidgetTheme.MakeTacticalButton("◎ Orbit", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            pOrbitBtn.MinHeight = 22;
            pOrbitBtn.Margin = new Thickness(0, 0, 6, 0);
            pOrbitBtn.Click += delegate { popCam.AutoFit = true; SwitchViewpoint(ViewHostCoreOrbit); popCam.FitToBounds(true); };
            hdrCtrls.Children.Add(pOrbitBtn);

            Action syncPopViewButtons = delegate
            {
                bool isT = (_activeViewpoint == ViewTieredFlow);
                bool isW = (_activeViewpoint == ViewWaterfall);
                bool isO = (_activeViewpoint == ViewHostCoreOrbit);

                Button stT = isT
                    ? WidgetTheme.MakeTacticalButton("⇄ Tiered", BrushGoldSelect, FrozenAlphaBrush(40, 250, 204, 21), BrushGoldSelect, new Thickness(7, 2, 7, 2))
                    : WidgetTheme.MakeTacticalButton("⇄ Tiered", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
                pTierBtn.Template = stT.Template;
                pTierBtn.Foreground = isT ? BrushGoldSelect : WidgetTheme.BrushTextSecondary;

                Button stW = isW
                    ? WidgetTheme.MakeTacticalButton("⇣ Waterfall", BrushGoldSelect, FrozenAlphaBrush(40, 250, 204, 21), BrushGoldSelect, new Thickness(7, 2, 7, 2))
                    : WidgetTheme.MakeTacticalButton("⇣ Waterfall", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
                pWaterBtn.Template = stW.Template;
                pWaterBtn.Foreground = isW ? BrushGoldSelect : WidgetTheme.BrushTextSecondary;

                Button stO = isO
                    ? WidgetTheme.MakeTacticalButton("◎ Orbit", BrushGoldSelect, FrozenAlphaBrush(40, 250, 204, 21), BrushGoldSelect, new Thickness(7, 2, 7, 2))
                    : WidgetTheme.MakeTacticalButton("◎ Orbit", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
                pOrbitBtn.Template = stO.Template;
                pOrbitBtn.Foreground = isO ? BrushGoldSelect : WidgetTheme.BrushTextSecondary;
            };

            Button popMarqueeBtn = WidgetTheme.MakeTacticalButton("⬚ Select", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            popMarqueeBtn.MinHeight = 22;
            popMarqueeBtn.Margin = new Thickness(0, 0, 4, 0);
            popMarqueeBtn.ToolTip = "Toggle rubber-band marquee multi-card selection (or hold Shift + Left-Drag)";
            popMarqueeBtn.Click += delegate
            {
                popCam.MarqueeModeEnabled = !popCam.MarqueeModeEnabled;
                Button styled = popCam.MarqueeModeEnabled
                    ? WidgetTheme.MakeTacticalButton("⬚ Select", BrushGoldSelect, FrozenAlphaBrush(42, 250, 204, 21), BrushGoldSelect, new Thickness(7, 2, 7, 2))
                    : WidgetTheme.MakeTacticalButton("⬚ Select", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
                popMarqueeBtn.Template = styled.Template;
                popMarqueeBtn.Foreground = popCam.MarqueeModeEnabled ? BrushGoldSelect : WidgetTheme.BrushTextSecondary;
            };
            hdrCtrls.Children.Add(popMarqueeBtn);

            Button popFoldFailBtn = WidgetTheme.MakeTacticalButton("Fold Failed", WidgetTheme.BrushCrimsonBright, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            popFoldFailBtn.MinHeight = 22;
            popFoldFailBtn.Margin = new Thickness(0, 0, 4, 0);
            popFoldFailBtn.Click += delegate
            {
                if (_currentReport == null || _currentReport.GraphNodes == null) return;
                int folded = 0;
                for (int i = 0; i < _currentReport.GraphNodes.Count; i++)
                {
                    AccessGraphNode fn = _currentReport.GraphNodes[i];
                    if (fn != null && fn.IsFailed && !string.IsNullOrEmpty(fn.Id))
                    {
                        if (_collapsedNodeIds.Add(fn.Id)) folded++;
                    }
                }
                if (folded > 0)
                {
                    PersistCollapsedSetForActiveViewpoint();
                    SyncCollapsedVisibility();
                    if (popCam.AutoFit) popCam.FitToBounds(true);
                }
            };
            hdrCtrls.Children.Add(popFoldFailBtn);

            Button popExpandAllBtn = WidgetTheme.MakeTacticalButton("Expand All", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            popExpandAllBtn.MinHeight = 22;
            popExpandAllBtn.Margin = new Thickness(0, 0, 4, 0);
            popExpandAllBtn.Click += delegate
            {
                if (_collapsedNodeIds.Count > 0)
                {
                    _collapsedNodeIds.Clear();
                    PersistCollapsedSetForActiveViewpoint();
                    SyncCollapsedVisibility();
                    if (popCam.AutoFit) popCam.FitToBounds(true);
                }
            };
            hdrCtrls.Children.Add(popExpandAllBtn);

            Button popResetDefaultBtn = WidgetTheme.MakeTacticalButton("↺ Reset Default", WidgetTheme.BrushAmberBright, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            popResetDefaultBtn.MinHeight = 22;
            popResetDefaultBtn.Margin = new Thickness(0, 0, 5, 0);
            popResetDefaultBtn.ToolTip = "Reset Access Topology map to default Tiered Flow view, expand all folded cards, and clear custom dragged positions";
            popResetDefaultBtn.Click += delegate
            {
                popCam.MarqueeModeEnabled = false;
                Button normalMarq = WidgetTheme.MakeTacticalButton("⬚ Select", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
                popMarqueeBtn.Template = normalMarq.Template;
                popMarqueeBtn.Foreground = WidgetTheme.BrushTextSecondary;
                popCam.AutoFit = true;
                ResetMapToDefault();
                popCam.FitToBounds(true);
            };
            hdrCtrls.Children.Add(popResetDefaultBtn);

            Button zOut = WidgetTheme.MakeTacticalButton("−", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            zOut.MinHeight = 22;
            zOut.Margin = new Thickness(0, 0, 3, 0);
            zOut.Click += delegate { popCam.StepZoomPercent(-10, true); };
            hdrCtrls.Children.Add(zOut);

            popZoomBtn.Margin = new Thickness(0, 0, 3, 0);
            popZoomBtn.Click += delegate { popCam.ResetZoomTo100(true); };
            hdrCtrls.Children.Add(popZoomBtn);

            Button zIn = WidgetTheme.MakeTacticalButton("+", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            zIn.MinHeight = 22;
            zIn.Margin = new Thickness(0, 0, 4, 0);
            zIn.Click += delegate { popCam.StepZoomPercent(10, true); };
            hdrCtrls.Children.Add(zIn);

            Button zFit = WidgetTheme.MakeTacticalButton("Fit", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(8, 2, 8, 2));
            zFit.MinHeight = 22;
            zFit.Click += delegate { popCam.FitToBounds(true); };
            hdrCtrls.Children.Add(zFit);

            Border bodyCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(7),
                ClipToBounds = true
            };
            Grid bodyGrid = new Grid();
            bodyGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            bodyGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            SetRow(popCam.ViewportHost, 0);
            bodyGrid.Children.Add(popCam.ViewportHost);

            // Floating Multi-Selection Action Bar inside Full Screen Access Topology Window
            TextBlock popSelCountTxt = WidgetTheme.MakeSingleLineText("1 selected", 10.4, FontWeights.Bold, BrushGoldSelect, WidgetTheme.FontMono);
            popSelCountTxt.Margin = new Thickness(2, 0, 8, 0);
            popSelCountTxt.VerticalAlignment = VerticalAlignment.Center;

            Button popAnalyzeBtn = WidgetTheme.MakeTacticalButton("Analyze Process", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(7, 2, 7, 2));
            popAnalyzeBtn.MinHeight = 21;
            popAnalyzeBtn.Margin = new Thickness(0, 0, 4, 0);
            popAnalyzeBtn.Click += delegate
            {
                string id = _primarySelectedNodeId;
                if (string.IsNullOrEmpty(id))
                {
                    foreach (string s in _selectedNodeIds) { id = s; break; }
                }
                AccessGraphNode an;
                if (!string.IsNullOrEmpty(id) && _graphNodeLookup.TryGetValue(id, out an))
                {
                    PivotToProcessForensics(an.CallerPid, an.CallerProcessName, an.CallerProcessPath, an.Kind);
                }
            };

            Button popIsoBtn = WidgetTheme.MakeTacticalButton("Isolate", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(7, 2, 7, 2));
            popIsoBtn.MinHeight = 21;
            popIsoBtn.Margin = new Thickness(0, 0, 4, 0);

            Button popInspectBtn = WidgetTheme.MakeTacticalButton("Inspect", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            popInspectBtn.MinHeight = 21;
            popInspectBtn.Margin = new Thickness(0, 0, 4, 0);

            Button popAlignRowBtn = WidgetTheme.MakeTacticalButton("Align Row", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            popAlignRowBtn.MinHeight = 21;
            popAlignRowBtn.Margin = new Thickness(0, 0, 4, 0);
            popAlignRowBtn.Click += delegate { popCam.AutoFit = false; AlignSelectedNodesRow(); };

            Button popAlignColBtn = WidgetTheme.MakeTacticalButton("Align Col", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            popAlignColBtn.MinHeight = 21;
            popAlignColBtn.Margin = new Thickness(0, 0, 4, 0);
            popAlignColBtn.Click += delegate { popCam.AutoFit = false; AlignSelectedNodesColumn(); };

            Button popCollapseBtn = WidgetTheme.MakeTacticalButton("Collapse", WidgetTheme.BrushAmberBright, WidgetTheme.BrushAmberDim, WidgetTheme.BrushAmber, new Thickness(7, 2, 7, 2));
            popCollapseBtn.MinHeight = 21;
            popCollapseBtn.Margin = new Thickness(0, 0, 4, 0);
            popCollapseBtn.Click += delegate { CollapseSelectedNodes(); };

            Button popClearSelBtn = WidgetTheme.MakeTacticalButton("✕", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(6, 2, 6, 2));
            popClearSelBtn.MinHeight = 21;
            popClearSelBtn.Click += delegate { ClearNodeSelection(); if (syncPop != null) syncPop(); };

            StackPanel popSelRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            popSelRow.Children.Add(popSelCountTxt);
            popSelRow.Children.Add(popAnalyzeBtn);
            popSelRow.Children.Add(popIsoBtn);
            popSelRow.Children.Add(popInspectBtn);
            popSelRow.Children.Add(popAlignRowBtn);
            popSelRow.Children.Add(popAlignColBtn);
            popSelRow.Children.Add(popCollapseBtn);
            popSelRow.Children.Add(popClearSelBtn);

            Border popSelBar = new Border
            {
                Background = FrozenAlphaBrush(232, 9, 14, 24),
                BorderBrush = BrushGoldSelect,
                BorderThickness = new Thickness(1.3),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(8, 4, 6, 4),
                Margin = new Thickness(12, 10, 12, 0),
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Top,
                Visibility = Visibility.Collapsed,
                Child = popSelRow
            };
            Panel.SetZIndex(popSelBar, 220);
            SetRow(popSelBar, 0);
            bodyGrid.Children.Add(popSelBar);

            Border legStrip = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(10, 5, 10, 5)
            };
            WrapPanel legWrap = new WrapPanel();
            legWrap.Children.Add(MakeLegendSwatch(Color.FromRgb(56, 189, 248), "RDP (3389)"));
            legWrap.Children.Add(MakeLegendSwatch(Color.FromRgb(16, 185, 129), "OpenSSH (22)"));
            legWrap.Children.Add(MakeLegendSwatch(Color.FromRgb(167, 139, 250), "Physical / KVM Console"));
            legWrap.Children.Add(MakeLegendSwatch(Color.FromRgb(245, 158, 11), "Windows Account"));
            legWrap.Children.Add(MakeLegendSwatch(Color.FromRgb(250, 204, 21), "Admin / Token Elevation"));
            legWrap.Children.Add(MakeLegendSwatch(Color.FromRgb(244, 63, 94), "Failed / Pre-Auth"));
            legStrip.Child = legWrap;
            SetRow(legStrip, 1);
            bodyGrid.Children.Add(legStrip);
            bodyCard.Child = bodyGrid;

            LiveMapPopoutWindow win = null;

            popIsoBtn.Click += delegate
            {
                _isolateSelectedSubgraph = !_isolateSelectedSubgraph;
                UpdateSelectionVisuals();
                if (syncPop != null) syncPop();
            };

            popInspectBtn.Click += delegate
            {
                string id = _primarySelectedNodeId;
                if (string.IsNullOrEmpty(id))
                {
                    foreach (string s in _selectedNodeIds) { id = s; break; }
                }
                AccessGraphNode an;
                if (!string.IsNullOrEmpty(id) && _graphNodeLookup.TryGetValue(id, out an) && win != null)
                {
                    OpenAccessNodeModalInPopout(win, an);
                }
            };

            Action updatePopSelUi = delegate
            {
                int sc = _selectedNodeIds.Count;
                if (sc > 0)
                {
                    popSelCountTxt.Text = sc == 1 ? "1 selected" : (sc + " selected");
                    popAlignRowBtn.Visibility = sc >= 2 ? Visibility.Visible : Visibility.Collapsed;
                    popAlignColBtn.Visibility = sc >= 2 ? Visibility.Visible : Visibility.Collapsed;
                    Button isoSt = _isolateSelectedSubgraph
                        ? WidgetTheme.MakeTacticalButton("Isolate ●", BrushGoldSelect, FrozenAlphaBrush(44, 250, 204, 21), BrushGoldSelect, new Thickness(7, 2, 7, 2))
                        : WidgetTheme.MakeTacticalButton("Isolate", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(7, 2, 7, 2));
                    popIsoBtn.Template = isoSt.Template;
                    popIsoBtn.Foreground = _isolateSelectedSubgraph ? BrushGoldSelect : WidgetTheme.BrushCyan;
                    popSelBar.Visibility = Visibility.Visible;
                }
                else
                {
                    popSelBar.Visibility = Visibility.Collapsed;
                }
            };

            syncPop = delegate
            {
                if (win != null && win.IsMouseCaptureWithin) return;
                syncPopViewButtons();
                if (win != null)
                {
                    win.SetHeaderTitle("Access & Network Topology Map (" + _activeWindowPreset + " · " + _activeViewpoint + ")");
                }
                RenderInteractivePopoutAccessStage(win, popCam, popRects, updatePopSelUi);
                updatePopSelUi();
                if (popCam.AutoFit) popCam.FitToBounds(false);
            };
            _refreshPopoutCallback = syncPop;

            win = new LiveMapPopoutWindow(
                _baseDir,
                "Access & Network Topology Map (" + _activeWindowPreset + " · " + _activeViewpoint + ")",
                hdrCtrls,
                bodyCard,
                delegate(bool isManualSync)
                {
                    RequestQueryNow(isManualSync);
                    syncPop();
                },
                delegate(KeyEventArgs ke)
                {
                    if (ke.Key == Key.Escape && (_selectedNodeIds.Count > 0 || _isolateSelectedSubgraph))
                    {
                        ClearNodeSelection();
                        syncPop();
                        ke.Handled = true;
                        return true;
                    }
                    return popCam.HandleShortcutKey(ke);
                },
                true);

            win.Closed += delegate
            {
                if (_activePopoutWin == win)
                {
                    _activePopoutWin = null;
                    _refreshPopoutCallback = null;
                    _lastPopoutInteractiveNodeCount = 0;
                }
            };

            _activePopoutWin = win;
            syncPop();
            win.Show();
            win.Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(delegate
            {
                popCam.FitToBounds(false);
            }));
            return win;
        }

        private void OpenAccessNodeModalInPopout(LiveMapPopoutWindow popWin, AccessGraphNode node)
        {
            if (popWin == null || node == null) return;
            Brush bg, bd, tfg, sfg, cfg;
            ResolveAccessNodePalette(node, out bg, out bd, out tfg, out sfg, out cfg);

            string body = !string.IsNullOrEmpty(node.FullDetailsText)
                ? node.FullDetailsText
                : ((node.DetailLine1 ?? "") + "\n" + (node.DetailLine2 ?? ""));

            popWin.ShowNodeInspectionModal(
                node.Callout ?? "ACCESS TOPOLOGY NODE",
                node.Title ?? "—",
                node.Subtitle ?? "",
                body,
                bg,
                bd,
                sfg,
                cfg,
                "Analyze Process & Binary",
                delegate
                {
                    PivotToProcessForensics(node.CallerPid, node.CallerProcessName, node.CallerProcessPath, node.Kind);
                });
        }

        private static void DrawBackdropBannerOn(Canvas layer, double x, double y, double width, string label)
        {
            Border b = new Border
            {
                Width = width,
                Background = FrozenAlphaBrush(150, 11, 17, 27),
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(8, 3, 8, 3)
            };
            TextBlock tb = WidgetTheme.MakeSingleLineText(label, 9.6, FontWeights.Bold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            tb.HorizontalAlignment = HorizontalAlignment.Center;
            b.Child = tb;
            Canvas.SetLeft(b, x);
            Canvas.SetTop(b, y);
            layer.Children.Add(b);
        }

        private static void DrawOrbitGuideRingOn(Canvas layer, Point center, double radius, string ringTitle)
        {
            double rx = radius;
            double ry = radius * 0.78;
            Ellipse ring = new Ellipse
            {
                Width = rx * 2.0,
                Height = ry * 2.0,
                Stroke = FrozenAlphaBrush(90, 32, 108, 78),
                StrokeThickness = 1.2,
                StrokeDashArray = new DoubleCollection(new double[] { 5.0, 4.0 })
            };
            Canvas.SetLeft(ring, center.X - rx);
            Canvas.SetTop(ring, center.Y - ry);
            layer.Children.Add(ring);

            TextBlock lbl = WidgetTheme.MakeSingleLineText(ringTitle, 9.0, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
            Canvas.SetLeft(lbl, center.X - 48.0);
            Canvas.SetTop(lbl, center.Y - ry - 14.0);
            layer.Children.Add(lbl);
        }

        private void RenderInteractivePopoutAccessStage(
            LiveMapPopoutWindow popWin,
            MapViewportCamera targetCam,
            Dictionary<string, Rect> targetRects,
            Action updatePopSelectionBar)
        {
            targetCam.BackdropLayer.Children.Clear();
            targetCam.EdgeLayer.Children.Clear();
            targetCam.NodeLayer.Children.Clear();
            targetRects.Clear();
            _lastPopoutInteractiveNodeCount = 0;

            if (_currentReport == null || _currentReport.GraphNodes == null) return;

            // Render active viewpoint stage headers / orbit rings on popCam.BackdropLayer
            if (_activeViewpoint == ViewTieredFlow)
            {
                double[] tierX = new double[] { 24.0, 424.0, 824.0, 1224.0 };
                string[] stageHeaders = new string[]
                {
                    "TIER 1 · SOURCE IPs & CONSOLE",
                    "TIER 2 · HOST ENTRY VECTORS",
                    "TIER 3 · WINDOWS ACCOUNTS",
                    "TIER 4 · PRIVILEGE ELEVATION"
                };
                for (int t = 0; t < 4; t++) DrawBackdropBannerOn(targetCam.BackdropLayer, tierX[t], 8.0, 290.0, stageHeaders[t]);
            }
            else if (_activeViewpoint == ViewHostCoreOrbit)
            {
                Point center = new Point(720.0, 500.0);
                DrawOrbitGuideRingOn(targetCam.BackdropLayer, center, 235.0, "ACCOUNTS RING");
                DrawOrbitGuideRingOn(targetCam.BackdropLayer, center, 405.0, "ENTRY VECTORS RING");
                DrawOrbitGuideRingOn(targetCam.BackdropLayer, center, 585.0, "PERIMETER ORIGINS RING");
            }

            Dictionary<string, Border> popBoxes = new Dictionary<string, Border>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, PortPlusBadgeInfo> popPortBadges = new Dictionary<string, PortPlusBadgeInfo>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> focusSet = (_isolateSelectedSubgraph && _selectedNodeIds.Count > 0)
                ? BuildIsolatedNodeSet()
                : null;
            Brush detailFg = FrozenBrush(168, 184, 202);

            Action positionPopBadges = delegate
            {
                foreach (KeyValuePair<string, PortPlusBadgeInfo> kv in popPortBadges)
                {
                    PortPlusBadgeInfo info = kv.Value;
                    if (info == null || info.Pill == null || info.Pill.Visibility != Visibility.Visible) continue;
                    Rect pr;
                    if (!targetRects.TryGetValue(kv.Key, out pr)) continue;
                    double estW = info.Label.Text.Length <= 1 ? 24.0 : (18.0 + (info.Label.Text.Length * 7.2));
                    if (info.HorizontalPort)
                    {
                        Canvas.SetLeft(info.Pill, Math.Round(pr.Right - 6.0));
                        Canvas.SetTop(info.Pill, Math.Round(pr.Top + (pr.Height * 0.5) - 11.0));
                    }
                    else
                    {
                        Canvas.SetLeft(info.Pill, Math.Round(pr.Left + (pr.Width * 0.5) - (estW * 0.5)));
                        Canvas.SetTop(info.Pill, Math.Round(pr.Bottom - 7.0));
                    }
                }
            };

            for (int i = 0; i < _currentReport.GraphNodes.Count; i++)
            {
                AccessGraphNode n = _currentReport.GraphNodes[i];
                if (n == null || string.IsNullOrEmpty(n.Id) || IsNodeHiddenOrFiltered(n.Id)) continue;
                Rect r;
                if (!_liveNodeRects.TryGetValue(n.Id, out r)) continue;
                targetRects[n.Id] = r;

                Brush bg, bd, tfg, sfg, cfg;
                ResolveAccessNodePalette(n, out bg, out bd, out tfg, out sfg, out cfg);
                double normThick = n.IsLive ? 1.9 : 1.4;
                bool isSel = _selectedNodeIds.Contains(n.Id);

                Border box = new Border
                {
                    Width = r.Width,
                    Height = r.Height,
                    Background = bg,
                    BorderBrush = isSel ? BrushGoldSelect : bd,
                    BorderThickness = new Thickness(isSel ? 2.4 : normThick),
                    CornerRadius = new CornerRadius(6),
                    ClipToBounds = true,
                    Cursor = Cursors.Hand,
                    Opacity = (focusSet == null || focusSet.Contains(n.Id)) ? 1.0 : 0.22,
                    ToolTip = "Drag to move (saves position for " + _activeViewpoint + ") · Click to select/inspect · Right-click -> Analyze Process, Service, Registry & Binary"
                };

                bool isPointerDown = false;
                bool hasDragged = false;
                bool wasAlreadySingleSelected = false;
                Point downVpPt = new Point();
                Point dragStartWorldPt = new Point();
                Dictionary<string, Rect> groupStartRects = new Dictionary<string, Rect>(StringComparer.OrdinalIgnoreCase);
                string capturedId = n.Id;
                AccessGraphNode capturedNode = n;
                Brush normalBorder = bd;

                box.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
                {
                    e.Handled = true;
                    bool ctrlHeld = (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control;
                    bool shiftHeld = (Keyboard.Modifiers & ModifierKeys.Shift) == ModifierKeys.Shift;

                    if (e.ClickCount == 2)
                    {
                        isPointerDown = false;
                        if (popWin != null) OpenAccessNodeModalInPopout(popWin, capturedNode);
                        return;
                    }

                    if (ctrlHeld || shiftHeld)
                    {
                        if (_selectedNodeIds.Contains(capturedId))
                        {
                            _selectedNodeIds.Remove(capturedId);
                        }
                        else
                        {
                            _selectedNodeIds.Add(capturedId);
                            _primarySelectedNodeId = capturedId;
                        }
                        UpdateSelectionVisuals();
                        if (_refreshPopoutCallback != null) _refreshPopoutCallback();
                        return;
                    }

                    wasAlreadySingleSelected = (_selectedNodeIds.Count == 1 && _selectedNodeIds.Contains(capturedId));
                    if (!_selectedNodeIds.Contains(capturedId))
                    {
                        _selectedNodeIds.Clear();
                        _selectedNodeIds.Add(capturedId);
                        _primarySelectedNodeId = capturedId;
                        UpdateSelectionVisuals();
                        foreach (KeyValuePair<string, Border> bkv in popBoxes)
                        {
                            bool selNow = _selectedNodeIds.Contains(bkv.Key);
                            Brush nb;
                            double nt;
                            if (selNow)
                            {
                                bkv.Value.BorderBrush = BrushGoldSelect;
                                bkv.Value.BorderThickness = new Thickness(2.4);
                            }
                            else
                            {
                                if (_liveNodeNormalBorders.TryGetValue(bkv.Key, out nb)) bkv.Value.BorderBrush = nb;
                                if (_liveNodeNormalThickness.TryGetValue(bkv.Key, out nt)) bkv.Value.BorderThickness = new Thickness(nt);
                            }
                        }
                        if (updatePopSelectionBar != null) updatePopSelectionBar();
                    }
                    else
                    {
                        _primarySelectedNodeId = capturedId;
                    }

                    isPointerDown = true;
                    hasDragged = false;
                    downVpPt = e.GetPosition(targetCam.ViewportHost);
                    dragStartWorldPt = targetCam.ScreenToWorld(downVpPt);

                    groupStartRects.Clear();
                    foreach (string selId in _selectedNodeIds)
                    {
                        Rect sr;
                        if (targetRects.TryGetValue(selId, out sr)) groupStartRects[selId] = sr;
                    }
                    if (!groupStartRects.ContainsKey(capturedId))
                    {
                        groupStartRects[capturedId] = targetRects[capturedId];
                    }

                    Panel.SetZIndex(box, 95);
                    box.CaptureMouse();
                };

                box.MouseMove += delegate(object s, MouseEventArgs e)
                {
                    if (!isPointerDown) return;
                    Point curVp = e.GetPosition(targetCam.ViewportHost);
                    if (!hasDragged)
                    {
                        if ((curVp - downVpPt).Length < 5.0) return;
                        hasDragged = true;
                        targetCam.AutoFit = false;
                        _camera.AutoFit = false;
                        box.Cursor = Cursors.SizeAll;
                    }

                    Point curWorld = targetCam.ScreenToWorld(curVp);
                    double rawDx = curWorld.X - dragStartWorldPt.X;
                    double rawDy = curWorld.Y - dragStartWorldPt.Y;

                    Rect anchorStart = groupStartRects[capturedId];
                    double snappedLeft, snappedTop;
                    double? guideX, guideY;
                    ComputeMagneticSnap(
                        capturedId,
                        new Rect(anchorStart.Left + rawDx, anchorStart.Top + rawDy, anchorStart.Width, anchorStart.Height),
                        out snappedLeft,
                        out snappedTop,
                        out guideX,
                        out guideY);

                    double finalDx = snappedLeft - anchorStart.Left;
                    double finalDy = snappedTop - anchorStart.Top;

                    foreach (KeyValuePair<string, Rect> kv in groupStartRects)
                    {
                        Rect sr = kv.Value;
                        Rect moved = new Rect(Math.Round(sr.Left + finalDx), Math.Round(sr.Top + finalDy), sr.Width, sr.Height);
                        targetRects[kv.Key] = moved;
                        SetNodePosition(kv.Key, moved);
                        Border pb;
                        if (popBoxes.TryGetValue(kv.Key, out pb))
                        {
                            Canvas.SetLeft(pb, moved.Left);
                            Canvas.SetTop(pb, moved.Top);
                        }
                    }

                    targetCam.ShowSnapGuides(guideX, guideY, ComputeVisibleWorldBounds());
                    positionPopBadges();
                    HashSet<string> curFocus = (_isolateSelectedSubgraph && _selectedNodeIds.Count > 0)
                        ? BuildIsolatedNodeSet()
                        : null;
                    DrawAccessEdgesOnCanvas(targetCam.EdgeLayer, _currentReport, targetRects, _activeViewpoint, curFocus);
                };

                box.MouseLeftButtonUp += delegate(object s, MouseButtonEventArgs e)
                {
                    if (!isPointerDown) return;
                    isPointerDown = false;
                    box.ReleaseMouseCapture();
                    targetCam.HideSnapGuides();
                    box.Cursor = Cursors.Hand;
                    Panel.SetZIndex(box, 20);
                    e.Handled = true;

                    if (hasDragged)
                    {
                        foreach (string movedId in groupStartRects.Keys)
                        {
                            Rect mr;
                            if (targetRects.TryGetValue(movedId, out mr))
                            {
                                SaveDraggedNodeCoordinateForActiveViewpoint(movedId, mr);
                            }
                        }
                        SavePersistedLayoutToDisk();
                        PositionAllPortPlusBadges();
                        RedrawEdges(_currentReport);
                    }
                    else if (wasAlreadySingleSelected && !targetCam.MarqueeModeEnabled && popWin != null)
                    {
                        OpenAccessNodeModalInPopout(popWin, capturedNode);
                    }
                };

                box.MouseRightButtonDown += delegate(object s, MouseButtonEventArgs e) { e.Handled = true; };
                box.MouseRightButtonUp += delegate(object s, MouseButtonEventArgs e)
                {
                    e.Handled = true;
                    OpenNodeContextMenu(capturedNode, box, popWin);
                };

                Grid inner = new Grid { Margin = new Thickness(10, 5, 8, 5), ClipToBounds = true };
                inner.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                inner.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

                Grid topHdr = new Grid();
                topHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                topHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                topHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                StackPanel hdrTextCol = new StackPanel();
                if (!string.IsNullOrEmpty(n.Callout))
                {
                    hdrTextCol.Children.Add(WidgetTheme.MakeSingleLineText(n.Callout.ToUpperInvariant(), 8.5, FontWeights.Bold, cfg, WidgetTheme.FontMono));
                }
                hdrTextCol.Children.Add(WidgetTheme.MakeSingleLineText(n.Title ?? "—", 11.4, FontWeights.Bold, tfg, WidgetTheme.FontMono));
                SetColumn(hdrTextCol, 0);
                topHdr.Children.Add(hdrTextCol);

                if (n.IsLive)
                {
                    Border liveBadge = new Border
                    {
                        Background = FrozenAlphaBrush(40, 0, 224, 112),
                        BorderBrush = WidgetTheme.BrushEmerald,
                        BorderThickness = new Thickness(1),
                        CornerRadius = new CornerRadius(6),
                        Padding = new Thickness(5, 0.5, 5, 0.5),
                        Margin = new Thickness(4, 0, 0, 0),
                        VerticalAlignment = VerticalAlignment.Top,
                        Child = WidgetTheme.MakeSingleLineText("● LIVE", 8.5, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono)
                    };
                    SetColumn(liveBadge, 1);
                    topHdr.Children.Add(liveBadge);
                }

                TextBlock collapseGlyph = new TextBlock
                {
                    Text = "−",
                    FontFamily = WidgetTheme.FontMono,
                    FontSize = 11.0,
                    FontWeight = FontWeights.Bold,
                    Foreground = WidgetTheme.BrushTextSecondary,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(0, -1, 0, 0)
                };
                Border collapseBtn = new Border
                {
                    Width = 18,
                    Height = 16,
                    Background = WidgetTheme.BrushInputBg,
                    BorderBrush = WidgetTheme.BrushBorder,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(3.5),
                    Margin = new Thickness(5, 0, 0, 0),
                    VerticalAlignment = VerticalAlignment.Top,
                    Cursor = Cursors.Hand,
                    ToolTip = "Collapse into glowing [+] connector port",
                    Child = collapseGlyph
                };
                collapseBtn.MouseEnter += delegate { collapseBtn.BorderBrush = normalBorder; collapseGlyph.Foreground = Brushes.White; };
                collapseBtn.MouseLeave += delegate { collapseBtn.BorderBrush = WidgetTheme.BrushBorder; collapseGlyph.Foreground = WidgetTheme.BrushTextSecondary; };
                collapseBtn.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
                {
                    e.Handled = true;
                    CollapseNodeLeg(capturedId);
                };
                collapseBtn.MouseLeftButtonUp += delegate(object s, MouseButtonEventArgs e) { e.Handled = true; };
                SetColumn(collapseBtn, 2);
                topHdr.Children.Add(collapseBtn);

                SetRow(topHdr, 0);
                inner.Children.Add(topHdr);

                StackPanel details = new StackPanel { Margin = new Thickness(0, 1.5, 2, 0) };
                if (!string.IsNullOrEmpty(n.Subtitle))
                {
                    details.Children.Add(WidgetTheme.MakeSingleLineText(n.Subtitle, 10.2, FontWeights.SemiBold, sfg, WidgetTheme.FontUi));
                }
                if (!string.IsNullOrEmpty(n.DetailLine1))
                {
                    details.Children.Add(WidgetTheme.MakeSingleLineText(n.DetailLine1, 9.8, FontWeights.Normal, detailFg, WidgetTheme.FontMono));
                }
                if (!string.IsNullOrEmpty(n.DetailLine2))
                {
                    details.Children.Add(WidgetTheme.MakeSingleLineText(n.DetailLine2, 9.8, FontWeights.Normal, n.IsLive ? WidgetTheme.BrushEmerald : FrozenBrush(142, 160, 180), WidgetTheme.FontMono));
                }
                SetRow(details, 1);
                inner.Children.Add(details);

                box.Child = inner;
                Canvas.SetLeft(box, r.Left);
                Canvas.SetTop(box, r.Top);
                Panel.SetZIndex(box, 20);
                targetCam.NodeLayer.Children.Add(box);
                popBoxes[n.Id] = box;
                _lastPopoutInteractiveNodeCount++;

                // Render glowing Gold [+] / [+N] port re-expand badge if this card has folded children
                PortPlusBadgeInfo mainPort;
                if (_portPlusBadges.TryGetValue(n.Id, out mainPort) && mainPort != null && mainPort.Pill != null && mainPort.Pill.Visibility == Visibility.Visible)
                {
                    TextBlock plusTxt = WidgetTheme.MakeSingleLineText(mainPort.Label.Text, 11.2, FontWeights.Bold, BrushGoldSelect, WidgetTheme.FontMono);
                    plusTxt.HorizontalAlignment = HorizontalAlignment.Center;
                    Border innerGold = new Border
                    {
                        Background = BrushGoldPortFill,
                        BorderBrush = BrushGoldSelect,
                        BorderThickness = new Thickness(1.6),
                        CornerRadius = new CornerRadius(10),
                        Padding = new Thickness(7, 1, 7, 1.5),
                        MinWidth = 22,
                        Child = plusTxt
                    };
                    Border outerGlow = new Border
                    {
                        Background = BrushGoldGlowRing,
                        CornerRadius = new CornerRadius(12),
                        Padding = new Thickness(2.2),
                        Visibility = Visibility.Visible,
                        Cursor = Cursors.Hand,
                        ToolTip = mainPort.Pill.ToolTip,
                        Child = innerGold
                    };
                    outerGlow.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
                    {
                        e.Handled = true;
                        ExpandAllFoldedChildrenOfParent(capturedId);
                    };
                    outerGlow.MouseLeftButtonUp += delegate(object s, MouseButtonEventArgs e) { e.Handled = true; };
                    Panel.SetZIndex(outerGlow, 85);
                    targetCam.NodeLayer.Children.Add(outerGlow);
                    popPortBadges[n.Id] = new PortPlusBadgeInfo
                    {
                        Pill = outerGlow,
                        Label = plusTxt,
                        HorizontalPort = (_activeViewpoint == ViewTieredFlow)
                    };
                }
            }

            positionPopBadges();
            DrawAccessEdgesOnCanvas(targetCam.EdgeLayer, _currentReport, targetRects, _activeViewpoint, focusSet);
        }

        // =========================================================================
        // HELPERS, DETAIL POPUP & PHOTO EXPORT
        // =========================================================================
        private void BuildNodeDetailPopupOverlay()
        {
            _nodePopupOverlay = new Grid
            {
                Background = new SolidColorBrush(Color.FromArgb(172, 4, 8, 18)),
                Visibility = Visibility.Collapsed
            };
            SetRow(_nodePopupOverlay, 0);
            SetRowSpan(_nodePopupOverlay, 3);
            Panel.SetZIndex(_nodePopupOverlay, 3500);

            _nodePopupOverlay.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (_nodePopupCard != null && !_nodePopupCard.IsMouseOver)
                {
                    e.Handled = true;
                    CloseExpandedGraphNodePopup();
                }
            };

            _nodePopupCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(2.0),
                CornerRadius = new CornerRadius(10),
                MinWidth = 520,
                MaxWidth = 860,
                MaxHeight = 520,
                Margin = new Thickness(24, 16, 24, 16),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                ClipToBounds = true
            };
            _nodePopupCard.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e) { e.Handled = true; };

            Grid cardLayout = new Grid();
            cardLayout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            cardLayout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            _nodePopupHeaderBorder = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(0, 0, 0, 1.5),
                CornerRadius = new CornerRadius(8, 8, 0, 0),
                Padding = new Thickness(14, 10, 12, 10)
            };

            Grid hdrGrid = new Grid();
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel titleCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            _nodePopupCalloutText = WidgetTheme.MakeSingleLineText("ACCESS TOPOLOGY CARD", 10.0, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            _nodePopupTitleText = new TextBlock
            {
                Text = "—",
                FontFamily = WidgetTheme.FontMono,
                FontSize = 14.5,
                FontWeight = FontWeights.Bold,
                Foreground = Brushes.White,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 2, 0, 2)
            };
            _nodePopupSubtitleText = new TextBlock
            {
                Text = "",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.6,
                FontWeight = FontWeights.SemiBold,
                Foreground = WidgetTheme.BrushTextSecondary,
                TextWrapping = TextWrapping.Wrap
            };
            titleCol.Children.Add(_nodePopupCalloutText);
            titleCol.Children.Add(_nodePopupTitleText);
            titleCol.Children.Add(_nodePopupSubtitleText);
            SetColumn(titleCol, 0);
            hdrGrid.Children.Add(titleCol);

            StackPanel btnBar = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Top };

            Button analyzePopupBtn = WidgetTheme.MakeTacticalButton("Analyze Process & Binary", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 4, 10, 4));
            analyzePopupBtn.Margin = new Thickness(0, 0, 6, 0);
            analyzePopupBtn.ToolTip = "Open full Traffic Analysis forensic breakdown of the process, service, registry keys & binary";
            analyzePopupBtn.Click += delegate
            {
                if (_activePopupNode == null) return;
                PivotToProcessForensics(_activePopupNode.CallerPid, _activePopupNode.CallerProcessName, _activePopupNode.CallerProcessPath, _activePopupNode.Kind);
            };
            btnBar.Children.Add(analyzePopupBtn);

            _nodePopupCopyBtn = WidgetTheme.MakeTacticalButton("Copy", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(11, 4, 11, 4));
            _nodePopupCopyBtn.Margin = new Thickness(0, 0, 6, 0);
            _nodePopupCopyBtn.Click += delegate
            {
                if (_activePopupNode == null) return;
                try
                {
                    Clipboard.SetText((_activePopupNode.Title ?? "") + "\n" + (_activePopupNode.FullDetailsText ?? ""));
                    if (_setFooterNotice != null) _setFooterNotice("Copied access topology card details to clipboard.");
                }
                catch { }
            };
            btnBar.Children.Add(_nodePopupCopyBtn);

            Button closeXBtn = WidgetTheme.MakeTacticalButton("X", WidgetTheme.BrushCrimson, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushCrimson, new Thickness(10, 4, 10, 4));
            closeXBtn.Click += delegate { CloseExpandedGraphNodePopup(); };
            btnBar.Children.Add(closeXBtn);

            SetColumn(btnBar, 1);
            hdrGrid.Children.Add(btnBar);
            _nodePopupHeaderBorder.Child = hdrGrid;
            SetRow(_nodePopupHeaderBorder, 0);
            cardLayout.Children.Add(_nodePopupHeaderBorder);

            ScrollViewer bodyScroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                Padding = new Thickness(14, 12, 14, 14),
                Background = WidgetTheme.BrushInputBg
            };
            _nodePopupBodyBox = new TextBox
            {
                IsReadOnly = true,
                BorderThickness = new Thickness(0),
                Background = Brushes.Transparent,
                Foreground = WidgetTheme.BrushTextPrimary,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.8,
                TextWrapping = TextWrapping.Wrap
            };
            bodyScroll.Content = _nodePopupBodyBox;
            SetRow(bodyScroll, 1);
            cardLayout.Children.Add(bodyScroll);

            _nodePopupCard.Child = cardLayout;
            _nodePopupOverlay.Children.Add(_nodePopupCard);
            Children.Add(_nodePopupOverlay);
        }

        private void ShowExpandedNodePopup(AccessGraphNode node, Brush hBg, Brush bBr, Brush sBr, Brush cBr)
        {
            if (node == null) return;
            _activePopupNode = node;
            _nodePopupCard.BorderBrush = bBr ?? WidgetTheme.BrushCyan;
            _nodePopupHeaderBorder.Background = hBg ?? WidgetTheme.BrushHeaderBg;
            _nodePopupHeaderBorder.BorderBrush = bBr ?? WidgetTheme.BrushCyan;
            _nodePopupCalloutText.Text = node.Callout ?? "ACCESS TOPOLOGY NODE";
            _nodePopupCalloutText.Foreground = cBr ?? WidgetTheme.BrushCyan;
            _nodePopupTitleText.Text = node.Title ?? "—";
            _nodePopupSubtitleText.Text = node.Subtitle ?? "";
            _nodePopupSubtitleText.Foreground = sBr ?? WidgetTheme.BrushTextSecondary;
            _nodePopupBodyBox.Text = !string.IsNullOrEmpty(node.FullDetailsText)
                ? node.FullDetailsText
                : ((node.DetailLine1 ?? "") + "\n" + (node.DetailLine2 ?? ""));
            _nodePopupOverlay.Visibility = Visibility.Visible;
            Focus();
        }

        public void CloseExpandedGraphNodePopup()
        {
            if (_nodePopupOverlay != null) _nodePopupOverlay.Visibility = Visibility.Collapsed;
            _activePopupNode = null;
        }

        private void SaveDisplayedTopologyPhotoInteractive()
        {
            if (_camera == null) return;
            RenderTargetBitmap rtb = _camera.ExportVisibleWorldBitmap();
            if (rtb == null) return;

            SaveFileDialog dlg = new SaveFileDialog
            {
                Title = "Save Access Topology Flow Map as Photo",
                Filter = "PNG Image (*.png)|*.png|JPEG Image (*.jpg;*.jpeg)|*.jpg;*.jpeg",
                DefaultExt = ".png",
                AddExtension = true,
                OverwritePrompt = true,
                FileName = string.Format("WinSecurePC-AccessTopology-{0}-{1}.png", _activeViewpoint, DateTime.Now.ToString("yyyyMMdd-HHmmss"))
            };
            bool? picked = _ownerWindow != null ? dlg.ShowDialog(_ownerWindow) : dlg.ShowDialog();
            if (picked == true && !string.IsNullOrEmpty(dlg.FileName))
            {
                try
                {
                    BitmapEncoder enc = dlg.FileName.EndsWith(".jpg", StringComparison.OrdinalIgnoreCase)
                        ? (BitmapEncoder)new JpegBitmapEncoder { QualityLevel = 95 }
                        : new PngBitmapEncoder();
                    enc.Frames.Add(BitmapFrame.Create(rtb));
                    using (FileStream fs = new FileStream(dlg.FileName, FileMode.Create, FileAccess.Write))
                    {
                        enc.Save(fs);
                    }
                    if (_setFooterNotice != null) _setFooterNotice("Saved Access Topology photo -> " + dlg.FileName);
                }
                catch (Exception ex)
                {
                    if (_setFooterNotice != null) _setFooterNotice("Failed to save photo: " + ex.Message);
                }
            }
        }

        private void StyleSortableGrid(DataGrid grid)
        {
            WidgetTheme.StyleDarkDataGrid(grid);
            grid.Sorting += delegate(object sender, DataGridSortingEventArgs e)
            {
                if (string.IsNullOrEmpty(e.Column.SortMemberPath)) return;
                ListSortDirection next = e.Column.SortDirection == ListSortDirection.Ascending
                    ? ListSortDirection.Descending
                    : ListSortDirection.Ascending;
                _sortMem[grid] = new GridSortMemory { SortPath = e.Column.SortMemberPath, Dir = next };
            };
        }

        private void BindCardGrid(DataGrid grid, IList items)
        {
            if (grid == null) return;
            grid.ItemsSource = items;
            GridSortMemory mem;
            if (_sortMem.TryGetValue(grid, out mem) && !string.IsNullOrEmpty(mem.SortPath))
            {
                ICollectionView view = CollectionViewSource.GetDefaultView(grid.ItemsSource);
                if (view != null)
                {
                    view.SortDescriptions.Clear();
                    view.SortDescriptions.Add(new SortDescription(mem.SortPath, mem.Dir));
                }
                for (int i = 0; i < grid.Columns.Count; i++)
                {
                    DataGridColumn col = grid.Columns[i];
                    col.SortDirection = string.Equals(col.SortMemberPath, mem.SortPath, StringComparison.Ordinal)
                        ? (ListSortDirection?)mem.Dir
                        : null;
                }
            }
        }

        private static StackPanel MakeLegendSwatch(Color c, string label)
        {
            StackPanel sp = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                Margin = new Thickness(0, 1, 9, 1),
                VerticalAlignment = VerticalAlignment.Center
            };
            SolidColorBrush br = new SolidColorBrush(c);
            br.Freeze();
            sp.Children.Add(new Border
            {
                Width = 10,
                Height = 10,
                CornerRadius = new CornerRadius(3),
                Background = br,
                Margin = new Thickness(0, 0, 4, 0),
                VerticalAlignment = VerticalAlignment.Center
            });
            sp.Children.Add(WidgetTheme.MakeSingleLineText(label, 9.7, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi));
            return sp;
        }

        private static void DrawArrowheadOn(Canvas edgeLayer, Point tip, Vector direction, Brush fill, double opacity)
        {
            if (direction.Length < 0.001) direction = new Vector(1, 0);
            direction.Normalize();
            Vector perp = new Vector(-direction.Y, direction.X);
            Point b1 = tip - (direction * 8.5) + (perp * 4.5);
            Point b2 = tip - (direction * 8.5) - (perp * 4.5);

            Polygon poly = new Polygon
            {
                Fill = fill,
                Opacity = opacity,
                Points = new PointCollection(new Point[] { tip, b1, b2 })
            };
            edgeLayer.Children.Add(poly);
        }

        private static void DrawEdgePillOn(Canvas edgeLayer, Point center, string text, Brush accent, double opacity)
        {
            Border tag = new Border
            {
                Background = WidgetTheme.BrushWindowBg,
                BorderBrush = accent,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 1.2, 6, 1.2),
                Opacity = opacity
            };
            tag.Child = WidgetTheme.MakeSingleLineText(text, 9.5, FontWeights.Bold, accent, WidgetTheme.FontUi);
            double estW = (text.Length * 5.9) + 14;
            Canvas.SetLeft(tag, center.X - (estW * 0.5));
            Canvas.SetTop(tag, center.Y - 10);
            Panel.SetZIndex(tag, 50);
            edgeLayer.Children.Add(tag);
        }

        private static Point EvalCubicBezier(Point p0, Point p1, Point p2, Point p3, double t)
        {
            double u = 1.0 - t;
            double tt = t * t;
            double uu = u * u;
            double uuu = uu * u;
            double ttt = tt * t;
            return new Point(
                (uuu * p0.X) + (3 * uu * t * p1.X) + (3 * u * tt * p2.X) + (ttt * p3.X),
                (uuu * p0.Y) + (3 * uu * t * p1.Y) + (3 * u * tt * p2.Y) + (ttt * p3.Y));
        }

        private static SolidColorBrush FrozenBrush(byte r, byte g, byte b)
        {
            SolidColorBrush br = new SolidColorBrush(Color.FromRgb(r, g, b));
            br.Freeze();
            return br;
        }

        private static SolidColorBrush FrozenAlphaBrush(byte a, byte r, byte g, byte b)
        {
            SolidColorBrush br = new SolidColorBrush(Color.FromArgb(a, r, g, b));
            br.Freeze();
            return br;
        }
    }
}
