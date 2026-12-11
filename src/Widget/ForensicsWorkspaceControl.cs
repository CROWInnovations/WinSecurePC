using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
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
    /// Interactive Forensics Workspace (SecurePC v2.4 Issue #1.1.A-E parity):
    /// - Full-viewport-height Flow Graph powered by 60fps MapViewportCamera on the left,
    /// - Resizable GridSplitter + collapsible ("⇥ Graphs") content-fitted single-column Dossier & Analytics Dock on the right,
    /// - Collapse-into-parent with glowing gold "+" / "+N" outgoing connector port re-expand pill badges,
    /// - Single & multi-card selection (Ctrl+Click, Shift+Drag / "⬚ Select" marquee), Isolate subgraph focus,
    ///   Align Row/Col, and formation group drag with 8px magnetic snap guides,
    /// - "⧉ Full Screen" modeless secondary-monitor LiveMapPopoutWindow + "VirusTotal Analyze" online dialog.
    /// </summary>
    public sealed class ForensicsWorkspaceControl : Grid
    {
        private const double DefaultDockWidth = 415.0;
        private const double MinDockWidth = 285.0;
        private const double MagneticSnapPx = 8.0;

        public const string ViewTieredFlow = "TieredFlow";
        public const string ViewWaterfall = "Waterfall";
        public const string ViewHostCoreOrbit = "HostCoreOrbit";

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
        private readonly Action<int, string, string> _requestInvestigation;
        private readonly Action<string> _setFooterNotice;
        private readonly string _customLayoutPath;
        private readonly string _baseDir;

        private Border _topBarBorder;
        private ComboBox _targetCombo;
        private TextBox _manualBox;
        private Button _toggleDockBtn;
        private bool _comboUpdating;
        private bool _suppressManualAutoQuery;
        private DispatcherTimer _debounceTimer;

        // Split Workspace (Col 0 = Flow Map, Col 1 = GridSplitter, Col 2 = Scrollable Dossier & Graphs Dock)
        private Grid _splitGrid;
        private ColumnDefinition _mapColDef;
        private ColumnDefinition _splitterColDef;
        private ColumnDefinition _dockColDef;
        private GridSplitter _dockSplitter;
        private Border _dockHostBorder;
        private bool _isDockVisible = true;
        private double _savedDockWidth = DefaultDockWidth;

        // Flow Map Camera, Viewpoint, Selection & Draggable Node State
        private string _activeViewpoint = ViewTieredFlow;
        private readonly Dictionary<string, Button> _viewpointBtns = new Dictionary<string, Button>(StringComparer.OrdinalIgnoreCase);
        private TextBlock _mapHeaderTitle;
        private MapViewportCamera _camera;
        private Button _zoomReadoutBtn;
        private Button _marqueeToggleBtn;
        private TextBlock _graphSubtitleBadge;
        private Border _selectionBarBorder;
        private TextBlock _selectionCountText;
        private Button _isolateSelectionBtn;
        private Button _alignRowBtn;
        private Button _alignColBtn;

        public string ActiveViewpoint
        {
            get { return _activeViewpoint; }
        }

        private readonly Dictionary<DataGrid, GridSortMemory> _sortMem = new Dictionary<DataGrid, GridSortMemory>();
        private readonly Dictionary<string, Rect> _liveNodeRects = new Dictionary<string, Rect>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Border> _liveNodeBoxes = new Dictionary<string, Border>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Brush> _liveNodeNormalBorders = new Dictionary<string, Brush>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, double> _liveNodeNormalThickness = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, TextBlock> _liveNodeCallouts = new Dictionary<string, TextBlock>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _collapsedNodeIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _collapsedIsolatedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _nodeParentMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, List<string>> _nodeChildrenMap = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, ForensicGraphNode> _graphNodeLookup = new Dictionary<string, ForensicGraphNode>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, PortPlusBadgeInfo> _portPlusBadges = new Dictionary<string, PortPlusBadgeInfo>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Size> _customGraphNodeSizes = new Dictionary<string, Size>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Point> _customGraphNodePositions = new Dictionary<string, Point>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _selectedNodeIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private string _primarySelectedNodeId;
        private bool _isolateSelectedSubgraph;

        // Pop-out secondary monitor window state
        private LiveMapPopoutWindow _activePopoutWin;
        private Action _refreshPopoutGraphCallback;
        private int _lastPopoutInteractiveNodeCount;

        public int PopoutInteractiveNodeCount
        {
            get { return _lastPopoutInteractiveNodeCount; }
        }

        // Execution & Artifact Breakdown Visual Bars (Top of Right Dock)
        private StackPanel _artifactBarsHost;
        private TextBlock _artifactSummaryBadge;

        // Dossier Value Controls
        private TextBlock _fValProcessName;
        private TextBlock _fValPid;
        private TextBlock _fValPpid;
        private TextBlock _fValExePath;
        private TextBlock _fValCmdLine;
        private TextBlock _fValSigHash;

        private TextBlock _fValInstallDate;
        private TextBlock _fValInstallTime;
        private TextBlock _fValInstallAccount;
        private TextBlock _fValRunCount;
        private TextBlock _fValLastRun;
        private TextBlock _fValService;
        private TextBlock _fValWebSummary;
        private TextBlock _fValAdId;
        private TextBlock _fValPageFrame;
        private TextBlock _fValServiceDesc;

        private DataGrid _registryGrid;
        private DataGrid _historyGrid;
        private DataGrid _browserUrlGrid;
        private ProcessForensicReport _currentReport;

        // Expanded Flow-Graph Node Full-Detail Popup Overlay
        private Grid _nodePopupOverlay;
        private Border _nodePopupCard;
        private Border _nodePopupHeaderBorder;
        private TextBlock _nodePopupCalloutText;
        private TextBlock _nodePopupTitleText;
        private TextBlock _nodePopupSubtitleText;
        private TextBox _nodePopupBodyBox;
        private Button _nodePopupCopyBtn;
        private ForensicGraphNode _activePopupNode;

        private static readonly SolidColorBrush BrushGoldSelect = FrozenBrush(250, 204, 21);
        private static readonly SolidColorBrush BrushGoldPortFill = FrozenBrush(66, 32, 6);
        private static readonly SolidColorBrush BrushGoldGlowRing = FrozenAlphaBrush(95, 250, 204, 21);

        public DataGrid PrimaryGrid { get { return _registryGrid; } }

        public ForensicsWorkspaceControl(
            Window ownerWindow,
            Action<int, string, string> requestInvestigation,
            Action<string> setFooterNotice,
            string customLayoutPath)
        {
            _ownerWindow = ownerWindow;
            _requestInvestigation = requestInvestigation;
            _setFooterNotice = setFooterNotice;
            _customLayoutPath = customLayoutPath;
            _baseDir = AppDomain.CurrentDomain.BaseDirectory;

            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            _debounceTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(480) };
            _debounceTimer.Tick += delegate
            {
                _debounceTimer.Stop();
                TriggerAutoQueryFromManualBox();
            };

            BuildTopBar();
            BuildSplitWorkspace();
            BuildNodeDetailPopupOverlay();
            LoadPersistedDockPreferences();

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

        private void BuildTopBar()
        {
            Border topBar = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 0, 0, 7)
            };

            Grid barGrid = new Grid();
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(240) });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock lblObs = WidgetTheme.MakeSingleLineText("Target Process:", 11.0, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            lblObs.Margin = new Thickness(0, 0, 6, 0);
            SetColumn(lblObs, 0);
            barGrid.Children.Add(lblObs);

            _targetCombo = WidgetTheme.MakeDarkComboBox(false, "Select any active or blocked process — forensic analysis runs automatically");
            _targetCombo.SelectionChanged += delegate
            {
                if (_comboUpdating) return;
                ForensicTargetOption opt = _targetCombo.SelectedItem as ForensicTargetOption;
                if (opt != null && (opt.Pid > 0 || !string.IsNullOrEmpty(opt.ProcessName)))
                {
                    _suppressManualAutoQuery = true;
                    _manualBox.Text = opt.Pid > 0
                        ? string.Format("{0} ({1})", opt.ProcessName, opt.Pid)
                        : opt.ProcessName;
                    _suppressManualAutoQuery = false;
                    if (_requestInvestigation != null)
                    {
                        _requestInvestigation(opt.Pid, opt.ProcessName, opt.ProcessPath);
                    }
                }
            };
            SetColumn(_targetCombo, 1);
            barGrid.Children.Add(_targetCombo);

            TextBlock lblManual = WidgetTheme.MakeSingleLineText("PID / Name / Path:", 11.0, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            lblManual.Margin = new Thickness(9, 0, 6, 0);
            SetColumn(lblManual, 2);
            barGrid.Children.Add(lblManual);

            _manualBox = new TextBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushAmber,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(7, 4, 7, 4),
                Margin = new Thickness(0, 0, 7, 0),
                MinHeight = 26,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.5,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = "Type or paste a PID, process name (e.g. chrome.exe), or executable path — auto-queries automatically"
            };
            _manualBox.TextChanged += delegate
            {
                if (_suppressManualAutoQuery) return;
                _debounceTimer.Stop();
                string txt = (_manualBox.Text ?? "").Trim();
                if (txt.Length >= 2)
                {
                    _debounceTimer.Start();
                }
            };
            _manualBox.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Enter)
                {
                    e.Handled = true;
                    _debounceTimer.Stop();
                    TriggerAutoQueryFromManualBox();
                }
            };
            SetColumn(_manualBox, 3);
            barGrid.Children.Add(_manualBox);

            Button analyzeNowBtn = WidgetTheme.MakeTacticalButton("Analyze", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 3, 10, 3));
            analyzeNowBtn.Margin = new Thickness(0, 0, 5, 0);
            analyzeNowBtn.ToolTip = "Run deep Traffic & Process Analysis (Lineage, Services, Registry, Binaries, Browser/Ad Frames & Network Flows)";
            analyzeNowBtn.Click += delegate { TriggerAutoQueryFromManualBox(); };
            SetColumn(analyzeNowBtn, 4);
            barGrid.Children.Add(analyzeNowBtn);

            Button autoSizeBtn = WidgetTheme.MakeTacticalButton("Reset Default", WidgetTheme.BrushAmberBright, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(9, 3, 9, 3));
            autoSizeBtn.Margin = new Thickness(0, 0, 5, 0);
            autoSizeBtn.ToolTip = "Reset Flow Map to default Tiered Flow view, clear custom card positions/sizes/folds, and balance the Dossier dock";
            autoSizeBtn.Click += delegate { AutoSizeAllCardsNow(); };
            SetColumn(autoSizeBtn, 5);
            barGrid.Children.Add(autoSizeBtn);

            Button vtBtn = WidgetTheme.MakeTacticalButton("VirusTotal Analyze", WidgetTheme.BrushCrimsonBright, WidgetTheme.BrushCrimsonDim, WidgetTheme.BrushCrimson, new Thickness(10, 3, 10, 3));
            vtBtn.Margin = new Thickness(0, 0, 5, 0);
            vtBtn.ToolTip = "Analyze or upload the investigated binary on VirusTotal and open the Results Window";
            vtBtn.Click += delegate { OpenVirusTotalForCurrentBinary(null); };
            SetColumn(vtBtn, 6);
            barGrid.Children.Add(vtBtn);

            Button copyBtn = WidgetTheme.MakeTacticalButton("Copy Dossier", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(9, 3, 9, 3));
            copyBtn.Margin = new Thickness(0, 0, 5, 0);
            copyBtn.Click += delegate { CopyCurrentDossier(); };
            SetColumn(copyBtn, 7);
            barGrid.Children.Add(copyBtn);

            _toggleDockBtn = WidgetTheme.MakeTacticalButton("⇥ Dossier", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(9, 3, 9, 3));
            _toggleDockBtn.ToolTip = "Show or hide the right-hand Traffic Analysis Dossier & Breakdown Dock";
            _toggleDockBtn.Click += delegate { ToggleRightDock(); };
            SetColumn(_toggleDockBtn, 8);
            barGrid.Children.Add(_toggleDockBtn);

            _topBarBorder = topBar;
            topBar.Child = barGrid;
            SetRow(topBar, 0);
            Children.Add(topBar);
        }

        private void BuildSplitWorkspace()
        {
            _splitGrid = new Grid();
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
                Width = new GridLength(DefaultDockWidth),
                MinWidth = MinDockWidth
            };

            _splitGrid.ColumnDefinitions.Add(_mapColDef);
            _splitGrid.ColumnDefinitions.Add(_splitterColDef);
            _splitGrid.ColumnDefinitions.Add(_dockColDef);

            Border mapCard = BuildFullHeightFlowMapCard();
            SetColumn(mapCard, 0);
            _splitGrid.Children.Add(mapCard);

            _dockSplitter = BuildTacticalGridSplitter();
            _dockSplitter.DragCompleted += delegate
            {
                if (_isDockVisible && _dockColDef.ActualWidth >= MinDockWidth)
                {
                    _savedDockWidth = Math.Round(_dockColDef.ActualWidth);
                    SavePersistedDockPreferences();
                }
                if (_camera != null && _camera.AutoFit)
                {
                    _camera.FitToBounds(true);
                }
            };
            SetColumn(_dockSplitter, 1);
            _splitGrid.Children.Add(_dockSplitter);

            _dockHostBorder = BuildRightAnalyticsAndDossierDock();
            SetColumn(_dockHostBorder, 2);
            _splitGrid.Children.Add(_dockHostBorder);

            SetRow(_splitGrid, 1);
            Children.Add(_splitGrid);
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
                ToolTip = "Drag left or right to resize the Flow Map vs. Graphs & Dossier Dock"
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
            hover.Setters.Add(new Setter(Border.BackgroundProperty, WidgetTheme.BrushEmerald, "GripBar"));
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
            if (!_isDockVisible)
            {
                _isDockVisible = true;
                double w = WidgetTheme.ClampSafe(_savedDockWidth, MinDockWidth, 720.0);
                _dockColDef.MinWidth = MinDockWidth;
                _dockColDef.Width = new GridLength(w);
                _dockSplitter.Visibility = Visibility.Visible;
                _dockHostBorder.Visibility = Visibility.Visible;

                Button onStyle = WidgetTheme.MakeTacticalButton("⇥ Dossier", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(8, 3, 8, 3));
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

                Button offStyle = WidgetTheme.MakeTacticalButton("⇤ Dossier", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 3, 8, 3));
                _toggleDockBtn.Template = offStyle.Template;
                _toggleDockBtn.Foreground = WidgetTheme.BrushTextSecondary;
            }

            SavePersistedDockPreferences();
            Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(delegate
            {
                if (_camera != null && _camera.AutoFit)
                {
                    _camera.FitToBounds(true);
                }
            }));
        }

        private void LoadPersistedDockPreferences()
        {
            List<ForensicCardPlacement> saved = ForensicsLayoutStore.Load(_customLayoutPath);
            if (saved == null) return;
            for (int i = 0; i < saved.Count; i++)
            {
                ForensicCardPlacement p = saved[i];
                if (p != null && string.Equals(p.CardId, "split_dock_state", StringComparison.OrdinalIgnoreCase))
                {
                    if (p.Width >= MinDockWidth && p.Width <= 800.0)
                    {
                        _savedDockWidth = Math.Round(p.Width);
                        if (_isDockVisible)
                        {
                            _dockColDef.Width = new GridLength(_savedDockWidth);
                        }
                    }
                    bool wantVisible = p.ZIndex != 0;
                    if (!wantVisible)
                    {
                        SetRightDockVisible(false);
                    }
                    break;
                }
            }
        }

        private void SavePersistedDockPreferences()
        {
            if (string.IsNullOrEmpty(_customLayoutPath)) return;
            List<ForensicCardPlacement> list = new List<ForensicCardPlacement>
            {
                new ForensicCardPlacement
                {
                    CardId = "split_dock_state",
                    X = 0,
                    Y = 0,
                    Width = _savedDockWidth,
                    Height = 0,
                    ZIndex = _isDockVisible ? 1 : 0
                }
            };
            ForensicsLayoutStore.Save(list, _customLayoutPath);
        }

        // =========================================================================
        // LEFT COLUMN: FULL-HEIGHT FLOW MAP CARD + CAMERA + CONTEXTUAL MULTI-SELECT BAR
        // =========================================================================
        private Border BuildFullHeightFlowMapCard()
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

            // Header Bar
            Border hdrBorder = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushCrimson,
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
            AddViewpointButton(viewPills, ViewTieredFlow, "⇄ Tiered Flow", "Left-to-right causal columns (Parent PPID -> Process -> Host/Web Artifacts -> Ad Frames -> Network Destinations)");
            AddViewpointButton(viewPills, ViewWaterfall, "⇣ Waterfall", "Top-to-bottom causal execution & web/endpoint escalation tree");
            AddViewpointButton(viewPills, ViewHostCoreOrbit, "◎ Host Core Orbit", "Concentric security perimeter rings orbiting the Investigated Process core");
            SetColumn(viewPills, 0);
            hdrGrid.Children.Add(viewPills);

            _mapHeaderTitle = WidgetTheme.MakeSingleLineText(
                "FLOW · TIERED",
                10.2,
                FontWeights.Bold,
                WidgetTheme.BrushCrimsonBright,
                WidgetTheme.FontMono);
            _mapHeaderTitle.VerticalAlignment = VerticalAlignment.Center;
            _mapHeaderTitle.Margin = new Thickness(0, 0, 6, 0);
            SetColumn(_mapHeaderTitle, 1);
            hdrGrid.Children.Add(_mapHeaderTitle);

            // Map Camera, Reset & Pop-out Controls
            StackPanel camBar = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };

            _marqueeToggleBtn = WidgetTheme.MakeTacticalButton("⬚ Select", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            _marqueeToggleBtn.MinHeight = 22;
            _marqueeToggleBtn.Margin = new Thickness(0, 0, 4, 0);
            _marqueeToggleBtn.ToolTip = "Toggle rubber-band marquee multi-card selection (or hold Shift + Left-Drag anytime)";
            _marqueeToggleBtn.Click += delegate { ToggleMarqueeSelectMode(); };
            camBar.Children.Add(_marqueeToggleBtn);

            Button expandAllBtn = WidgetTheme.MakeTacticalButton("Expand All", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            expandAllBtn.MinHeight = 22;
            expandAllBtn.Margin = new Thickness(0, 0, 4, 0);
            expandAllBtn.ToolTip = "Expand all tucked branches across the Flow Map";
            expandAllBtn.Click += delegate
            {
                if (_collapsedNodeIds.Count > 0 || _collapsedIsolatedIds.Count > 0)
                {
                    _collapsedNodeIds.Clear();
                    _collapsedIsolatedIds.Clear();
                    SyncCollapsedGraphVisibility();
                }
            };
            camBar.Children.Add(expandAllBtn);

            Button resetDefaultBtn = WidgetTheme.MakeTacticalButton("↺ Reset Default", WidgetTheme.BrushAmberBright, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            resetDefaultBtn.MinHeight = 22;
            resetDefaultBtn.Margin = new Thickness(0, 0, 4, 0);
            resetDefaultBtn.ToolTip = "Reset Flow Map to default Tiered Flow view, expand all folded cards, and restore default card sizes & positions";
            resetDefaultBtn.Click += delegate { ResetMapToDefault(); };
            camBar.Children.Add(resetDefaultBtn);

            Button fitBtn = WidgetTheme.MakeTacticalButton("Fit", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(8, 2, 8, 2));
            fitBtn.MinHeight = 22;
            fitBtn.Margin = new Thickness(0, 0, 4, 0);
            fitBtn.ToolTip = "Smoothly fit and center all visible Flow Map cards (F or double-click background)";
            fitBtn.Click += delegate { _camera.FitToBounds(true); };
            camBar.Children.Add(fitBtn);

            Button zoomOutBtn = WidgetTheme.MakeTacticalButton("−", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            zoomOutBtn.MinHeight = 22;
            zoomOutBtn.Margin = new Thickness(0, 0, 3, 0);
            zoomOutBtn.ToolTip = "Step zoom out 10% (-)";
            zoomOutBtn.Click += delegate { _camera.StepZoomPercent(-10, true); };
            camBar.Children.Add(zoomOutBtn);

            _zoomReadoutBtn = WidgetTheme.MakeTacticalButton("100%", WidgetTheme.BrushCyan, WidgetTheme.BrushInputBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            _zoomReadoutBtn.MinHeight = 22;
            _zoomReadoutBtn.Margin = new Thickness(0, 0, 3, 0);
            _zoomReadoutBtn.ToolTip = "Click to smoothly reset zoom to 100% (0)";
            _zoomReadoutBtn.Click += delegate { _camera.ResetZoomTo100(true); };
            camBar.Children.Add(_zoomReadoutBtn);

            Button zoomInBtn = WidgetTheme.MakeTacticalButton("+", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            zoomInBtn.MinHeight = 22;
            zoomInBtn.Margin = new Thickness(0, 0, 4, 0);
            zoomInBtn.ToolTip = "Step zoom in 10% (+)";
            zoomInBtn.Click += delegate { _camera.StepZoomPercent(10, true); };
            camBar.Children.Add(zoomInBtn);

            Button savePhotoBtn = WidgetTheme.MakeTacticalButton("Save Photo", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            savePhotoBtn.MinHeight = 22;
            savePhotoBtn.Margin = new Thickness(0, 0, 4, 0);
            savePhotoBtn.ToolTip = "Export a crisp PNG/JPEG snapshot of the currently visible Flow Map";
            savePhotoBtn.Click += delegate { SaveDisplayedFlowGraphPhotoInteractive(); };
            camBar.Children.Add(savePhotoBtn);

            Button popoutBtn = WidgetTheme.MakeTacticalButton("⧉ Full Screen", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(8, 2, 8, 2));
            popoutBtn.MinHeight = 22;
            popoutBtn.ToolTip = "Open a dedicated live-updating Flow Map window for fullscreen or secondary-monitor SOC viewing";
            popoutBtn.Click += delegate { OpenPopoutMapWindow(); };
            camBar.Children.Add(popoutBtn);

            SetColumn(camBar, 2);
            hdrGrid.Children.Add(camBar);
            hdrBorder.Child = hdrGrid;
            SetRow(hdrBorder, 0);
            cardGrid.Children.Add(hdrBorder);
            SyncViewpointButtonsVisual();

            // Viewport Stage + Floating Multi-Select Bar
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
            swatches.Children.Add(MakeLegendSwatch(Color.FromRgb(245, 158, 11), "Source / Parent"));
            swatches.Children.Add(MakeLegendSwatch(Color.FromRgb(225, 29, 72), "Investigated Process"));
            swatches.Children.Add(MakeLegendSwatch(Color.FromRgb(16, 185, 129), "Website Visited"));
            swatches.Children.Add(MakeLegendSwatch(Color.FromRgb(234, 179, 8), "Ad / Iframe"));
            swatches.Children.Add(MakeLegendSwatch(Color.FromRgb(139, 92, 246), "Registry"));
            swatches.Children.Add(MakeLegendSwatch(Color.FromRgb(234, 88, 12), "Child Binary"));
            swatches.Children.Add(MakeLegendSwatch(Color.FromRgb(244, 63, 94), "Blocked"));
            swatches.Children.Add(MakeLegendSwatch(Color.FromRgb(56, 189, 248), "Allowed / FVEY"));
            SetColumn(swatches, 0);
            legGrid.Children.Add(swatches);

            _graphSubtitleBadge = WidgetTheme.MakeSingleLineText(
                "Click to select/inspect · Ctrl+Click / Shift+Drag multi-select · [−] tucks into [+] port",
                9.8,
                FontWeights.Normal,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontMono);
            _graphSubtitleBadge.HorizontalAlignment = HorizontalAlignment.Right;
            _graphSubtitleBadge.Margin = new Thickness(8, 0, 0, 0);
            SetColumn(_graphSubtitleBadge, 1);
            legGrid.Children.Add(_graphSubtitleBadge);

            legendStrip.Child = legGrid;
            SetRow(legendStrip, 2);
            cardGrid.Children.Add(legendStrip);

            RenderPlaceholderGraph();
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

            StackPanel row = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };

            _selectionCountText = WidgetTheme.MakeSingleLineText("1 selected", 10.6, FontWeights.Bold, BrushGoldSelect, WidgetTheme.FontMono);
            _selectionCountText.Margin = new Thickness(2, 0, 8, 0);
            row.Children.Add(_selectionCountText);

            _isolateSelectionBtn = WidgetTheme.MakeTacticalButton("Isolate", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(7, 2, 7, 2));
            _isolateSelectionBtn.MinHeight = 22;
            _isolateSelectionBtn.Margin = new Thickness(0, 0, 4, 0);
            _isolateSelectionBtn.ToolTip = "Dim unrelated nodes and edges so the selected causal path stands out";
            _isolateSelectionBtn.Click += delegate
            {
                _isolateSelectedSubgraph = !_isolateSelectedSubgraph;
                UpdateSelectionVisuals();
            };
            row.Children.Add(_isolateSelectionBtn);

            Button inspectBtn = WidgetTheme.MakeTacticalButton("Inspect", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(7, 2, 7, 2));
            inspectBtn.MinHeight = 22;
            inspectBtn.Margin = new Thickness(0, 0, 4, 0);
            inspectBtn.ToolTip = "Open full forensic card dossier (Copy & Screenshot)";
            inspectBtn.Click += delegate
            {
                InspectPrimarySelectedNode();
            };
            row.Children.Add(inspectBtn);

            _alignRowBtn = WidgetTheme.MakeTacticalButton("Align Row", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            _alignRowBtn.MinHeight = 22;
            _alignRowBtn.Margin = new Thickness(0, 0, 4, 0);
            _alignRowBtn.ToolTip = "Align all selected cards cleanly along a horizontal row";
            _alignRowBtn.Click += delegate { AlignSelectedNodesRow(); };
            row.Children.Add(_alignRowBtn);

            _alignColBtn = WidgetTheme.MakeTacticalButton("Align Col", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            _alignColBtn.MinHeight = 22;
            _alignColBtn.Margin = new Thickness(0, 0, 4, 0);
            _alignColBtn.ToolTip = "Align all selected cards cleanly along a vertical column";
            _alignColBtn.Click += delegate { AlignSelectedNodesColumn(); };
            row.Children.Add(_alignColBtn);

            Button collapseSelBtn = WidgetTheme.MakeTacticalButton("Collapse", WidgetTheme.BrushAmberBright, WidgetTheme.BrushAmberDim, WidgetTheme.BrushAmber, new Thickness(7, 2, 7, 2));
            collapseSelBtn.MinHeight = 22;
            collapseSelBtn.Margin = new Thickness(0, 0, 4, 0);
            collapseSelBtn.ToolTip = "Collapse selected card legs into their parent [+] ports";
            collapseSelBtn.Click += delegate { CollapseSelectedNodes(); };
            row.Children.Add(collapseSelBtn);

            Button clearSelBtn = WidgetTheme.MakeTacticalButton("✕", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(6, 2, 6, 2));
            clearSelBtn.MinHeight = 22;
            clearSelBtn.ToolTip = "Clear selection & exit Isolate focus (Esc)";
            clearSelBtn.Click += delegate { ClearNodeSelection(); };
            row.Children.Add(clearSelBtn);

            bar.Child = row;
            return bar;
        }

        private void ToggleMarqueeSelectMode()
        {
            if (_camera == null) return;
            _camera.MarqueeModeEnabled = !_camera.MarqueeModeEnabled;
            if (_camera.MarqueeModeEnabled)
            {
                Button activeStyle = WidgetTheme.MakeTacticalButton("⬚ Select", BrushGoldSelect, FrozenAlphaBrush(42, 250, 204, 21), BrushGoldSelect, new Thickness(8, 2, 8, 2));
                _marqueeToggleBtn.Template = activeStyle.Template;
                _marqueeToggleBtn.Foreground = BrushGoldSelect;
            }
            else
            {
                Button normalStyle = WidgetTheme.MakeTacticalButton("⬚ Select", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
                _marqueeToggleBtn.Template = normalStyle.Template;
                _marqueeToggleBtn.Foreground = WidgetTheme.BrushTextSecondary;
            }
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
                    if (string.IsNullOrEmpty(_primarySelectedNodeId))
                    {
                        _primarySelectedNodeId = kv.Key;
                    }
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
            string targetId = _primarySelectedNodeId;
            if (string.IsNullOrEmpty(targetId))
            {
                foreach (string id in _selectedNodeIds)
                {
                    targetId = id;
                    break;
                }
            }
            if (!string.IsNullOrEmpty(targetId))
            {
                OpenNodeDetailShowcase(targetId);
            }
        }

        private void AlignSelectedNodesRow()
        {
            if (_selectedNodeIds.Count < 2) return;
            _camera.AutoFit = false;

            double targetY = double.MaxValue;
            List<string> ids = new List<string>(_selectedNodeIds);
            for (int i = 0; i < ids.Count; i++)
            {
                Rect r;
                if (_liveNodeRects.TryGetValue(ids[i], out r) && !IsNodeHiddenByCollapse(ids[i]))
                {
                    if (r.Top < targetY) targetY = r.Top;
                }
            }
            if (targetY == double.MaxValue) return;

            for (int i = 0; i < ids.Count; i++)
            {
                Rect r;
                if (_liveNodeRects.TryGetValue(ids[i], out r) && !IsNodeHiddenByCollapse(ids[i]))
                {
                    Rect next = new Rect(r.Left, Math.Round(targetY), r.Width, r.Height);
                    SetGraphNodePosition(ids[i], next);
                    SaveCustomPositionForActiveViewpoint(ids[i], new Point(next.Left, next.Top));
                }
            }
            PositionAllPortPlusBadges();
            RedrawGraphEdges(_currentReport);
            if (_refreshPopoutGraphCallback != null) _refreshPopoutGraphCallback();
        }

        private void AlignSelectedNodesColumn()
        {
            if (_selectedNodeIds.Count < 2) return;
            _camera.AutoFit = false;

            double targetX = double.MaxValue;
            List<string> ids = new List<string>(_selectedNodeIds);
            for (int i = 0; i < ids.Count; i++)
            {
                Rect r;
                if (_liveNodeRects.TryGetValue(ids[i], out r) && !IsNodeHiddenByCollapse(ids[i]))
                {
                    if (r.Left < targetX) targetX = r.Left;
                }
            }
            if (targetX == double.MaxValue) return;

            for (int i = 0; i < ids.Count; i++)
            {
                Rect r;
                if (_liveNodeRects.TryGetValue(ids[i], out r) && !IsNodeHiddenByCollapse(ids[i]))
                {
                    Rect next = new Rect(Math.Round(targetX), r.Top, r.Width, r.Height);
                    SetGraphNodePosition(ids[i], next);
                    SaveCustomPositionForActiveViewpoint(ids[i], new Point(next.Left, next.Top));
                }
            }
            PositionAllPortPlusBadges();
            RedrawGraphEdges(_currentReport);
            if (_refreshPopoutGraphCallback != null) _refreshPopoutGraphCallback();
        }

        private void CollapseSelectedNodes()
        {
            if (_selectedNodeIds.Count == 0) return;
            List<string> copy = new List<string>(_selectedNodeIds);
            ClearNodeSelection();
            for (int i = 0; i < copy.Count; i++)
            {
                CollapseGraphNodeLeg(copy[i]);
            }
        }

        private HashSet<string> BuildIsolatedConnectedNodeSet()
        {
            HashSet<string> focus = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string sel in _selectedNodeIds)
            {
                focus.Add(sel);
                string cur = sel;
                string parent;
                int guard = 0;
                while (guard++ < 64 && _nodeParentMap.TryGetValue(cur, out parent) && !string.IsNullOrEmpty(parent))
                {
                    focus.Add(parent);
                    cur = parent;
                }
                AddDescendantsToSet(sel, focus);
            }
            if (_currentReport != null && _currentReport.GraphEdges != null)
            {
                for (int i = 0; i < _currentReport.GraphEdges.Count; i++)
                {
                    ForensicGraphEdge e = _currentReport.GraphEdges[i];
                    if (e == null) continue;
                    if (_selectedNodeIds.Contains(e.FromId)) focus.Add(e.ToId);
                    if (_selectedNodeIds.Contains(e.ToId)) focus.Add(e.FromId);
                }
            }
            return focus;
        }

        private void AddDescendantsToSet(string rootId, HashSet<string> target)
        {
            List<string> kids;
            if (_nodeChildrenMap.TryGetValue(rootId, out kids))
            {
                for (int i = 0; i < kids.Count; i++)
                {
                    if (target.Add(kids[i]))
                    {
                        AddDescendantsToSet(kids[i], target);
                    }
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

            HashSet<string> focusSet = (_isolateSelectedSubgraph && count > 0)
                ? BuildIsolatedConnectedNodeSet()
                : null;

            foreach (KeyValuePair<string, Border> kv in _liveNodeBoxes)
            {
                string nid = kv.Key;
                Border box = kv.Value;
                bool isSel = _selectedNodeIds.Contains(nid);
                if (isSel)
                {
                    box.BorderBrush = BrushGoldSelect;
                    box.BorderThickness = new Thickness(2.4);
                }
                else
                {
                    Brush normB;
                    if (_liveNodeNormalBorders.TryGetValue(nid, out normB))
                    {
                        box.BorderBrush = normB;
                    }
                    double normT;
                    if (_liveNodeNormalThickness.TryGetValue(nid, out normT))
                    {
                        box.BorderThickness = new Thickness(normT);
                    }
                }

                double op = (focusSet == null || focusSet.Contains(nid)) ? 1.0 : 0.22;
                box.Opacity = op;
                TextBlock callout;
                if (_liveNodeCallouts.TryGetValue(nid, out callout))
                {
                    callout.Opacity = op;
                }
            }

            if (_currentReport != null)
            {
                RedrawGraphEdges(_currentReport);
            }
        }

        private Rect ComputeVisibleWorldBounds()
        {
            double minX = double.MaxValue;
            double minY = double.MaxValue;
            double maxX = double.MinValue;
            double maxY = double.MinValue;
            int count = 0;

            foreach (KeyValuePair<string, Rect> kv in _liveNodeRects)
            {
                if (IsNodeHiddenByCollapse(kv.Key)) continue;
                count++;
                Rect r = kv.Value;
                double topY = _liveNodeCallouts.ContainsKey(kv.Key) ? (r.Top - 16.0) : (r.Top - 4.0);
                if (r.Left < minX) minX = r.Left;
                if (topY < minY) minY = topY;
                if (r.Right > maxX) maxX = r.Right;
                if (r.Bottom + 12.0 > maxY) maxY = r.Bottom + 12.0;
            }

            foreach (KeyValuePair<string, PortPlusBadgeInfo> kv in _portPlusBadges)
            {
                PortPlusBadgeInfo p = kv.Value;
                if (p != null && p.Pill != null && p.Pill.Visibility == Visibility.Visible)
                {
                    double px = Canvas.GetLeft(p.Pill);
                    double py = Canvas.GetTop(p.Pill);
                    if (!double.IsNaN(px) && !double.IsNaN(py) && count > 0)
                    {
                        if (px + 34.0 > maxX) maxX = px + 34.0;
                        if (py + 26.0 > maxY) maxY = py + 26.0;
                    }
                }
            }

            if (_activeViewpoint == ViewHostCoreOrbit && count > 0)
            {
                minX = Math.Min(minX, 130.0);
                minY = Math.Min(minY, 24.0);
                maxX = Math.Max(maxX, 1390.0);
                maxY = Math.Max(maxY, 1015.0);
            }
            else if (_activeViewpoint == ViewTieredFlow && count > 0)
            {
                minY = Math.Min(minY, 4.0);
            }

            if (count == 0 || minX >= maxX || minY >= maxY)
            {
                return new Rect(0, 0, 760, 220);
            }
            return new Rect(minX, minY, Math.Max(160.0, maxX - minX), Math.Max(80.0, maxY - minY));
        }

        // =========================================================================
        // RIGHT COLUMN: SCROLLABLE CONTENT-FITTED GRAPHS & DOSSIER DOCK
        // =========================================================================
        private Border BuildRightAnalyticsAndDossierDock()
        {
            Border dockOuter = new Border
            {
                Background = Brushes.Transparent,
                Padding = new Thickness(0)
            };

            ScrollViewer sv = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Padding = new Thickness(0, 0, 3, 0)
            };

            StackPanel stack = new StackPanel
            {
                Orientation = Orientation.Vertical
            };

            // 1. Execution & Artifact Breakdown Chart Card (with explicit color-swatch legend)
            stack.Children.Add(WrapDockCard(
                "EXECUTION & ARTIFACT BREAKDOWN",
                WidgetTheme.BrushEmerald,
                BuildArtifactBreakdownChartBody()));

            // 2. Process Lineage & Executable Identity
            stack.Children.Add(WrapDockCard(
                "PROCESS LINEAGE & EXECUTABLE IDENTITY",
                WidgetTheme.BrushCyan,
                BuildLineageCardBody()));

            // 3. Install Provenance, Service & Website Attribution
            stack.Children.Add(WrapDockCard(
                "INSTALL PROVENANCE, SERVICE & WEB ATTRIBUTION",
                WidgetTheme.BrushAmber,
                BuildProvenanceCardBody()));

            // 4. Browser URL History, Ad ID & Page Frame Log
            stack.Children.Add(WrapDockCard(
                "BROWSER URL HISTORY, AD ID & PAGE FRAME LOG",
                WidgetTheme.BrushEmerald,
                BuildBrowserUrlHistoryCardBody()));

            // 5. Registry Persistence & Uninstall
            stack.Children.Add(WrapDockCard(
                "REGISTRY PERSISTENCE & UNINSTALL KEYS",
                FrozenBrush(167, 139, 250),
                BuildRegistryCardBody()));

            // 6. Process & Executable Run History
            stack.Children.Add(WrapDockCard(
                "PROCESS & EXECUTABLE RUN HISTORY",
                WidgetTheme.BrushGentleOrange,
                BuildHistoryCardBody()));

            sv.Content = stack;
            dockOuter.Child = sv;
            return dockOuter;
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
                MinHeight = 27
            };
            hdr.Child = WidgetTheme.MakeSingleLineText(title, 10.3, FontWeights.Bold, accent, WidgetTheme.FontMono);
            sp.Children.Add(hdr);

            sp.Children.Add(body);
            card.Child = sp;
            return card;
        }

        private UIElement BuildArtifactBreakdownChartBody()
        {
            StackPanel sp = new StackPanel { Margin = new Thickness(10, 7, 10, 8) };

            WrapPanel legend = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
            legend.Children.Add(MakeLegendSwatch(Color.FromRgb(56, 189, 248), "OS Runs"));
            legend.Children.Add(MakeLegendSwatch(Color.FromRgb(245, 158, 11), "Network Flows"));
            legend.Children.Add(MakeLegendSwatch(Color.FromRgb(16, 185, 129), "Web / Frames"));
            legend.Children.Add(MakeLegendSwatch(Color.FromRgb(167, 139, 250), "Registry Keys"));
            legend.Children.Add(MakeLegendSwatch(Color.FromRgb(244, 63, 94), "Run History"));
            sp.Children.Add(legend);

            _artifactSummaryBadge = WidgetTheme.MakeSingleLineText(
                "Select a process to view execution & artifact telemetry bars.",
                10.3,
                FontWeights.SemiBold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontUi);
            _artifactSummaryBadge.Margin = new Thickness(0, 0, 0, 6);
            sp.Children.Add(_artifactSummaryBadge);

            _artifactBarsHost = new StackPanel();
            sp.Children.Add(_artifactBarsHost);
            return sp;
        }

        private void RebuildArtifactBreakdownBars(ProcessForensicReport rep)
        {
            if (_artifactBarsHost == null) return;
            _artifactBarsHost.Children.Clear();
            if (rep == null)
            {
                return;
            }

            int runs = Math.Max(0, rep.RunCountTotal);
            int flows = Math.Max(0, rep.NetworkSessionsLogged);
            int urls = rep.BrowserUrlHistory != null ? rep.BrowserUrlHistory.Count : 0;
            int regs = rep.RegistryEntries != null ? rep.RegistryEntries.Count : 0;
            int hist = rep.ExecutionHistory != null ? rep.ExecutionHistory.Count : 0;
            int nodes = rep.GraphNodes != null ? rep.GraphNodes.Count : 0;

            _artifactSummaryBadge.Text = string.Format(
                "{0} (PID {1}) · {2} Flow Nodes · {3} Runs · {4} Net Flows",
                rep.ProcessName ?? "Process",
                rep.ProcessId,
                nodes,
                runs,
                flows);

            int maxVal = Math.Max(1, Math.Max(runs, Math.Max(flows, Math.Max(urls, Math.Max(regs, hist)))));

            AddCompactHorizontalBar(_artifactBarsHost, "OS Executions", runs, maxVal, FrozenBrush(56, 189, 248));
            AddCompactHorizontalBar(_artifactBarsHost, "Logged Net Flows", flows, maxVal, FrozenBrush(245, 158, 11));
            AddCompactHorizontalBar(_artifactBarsHost, "Web / Ad Frames", urls, maxVal, FrozenBrush(16, 185, 129));
            AddCompactHorizontalBar(_artifactBarsHost, "Registry Artifacts", regs, maxVal, FrozenBrush(167, 139, 250));
            AddCompactHorizontalBar(_artifactBarsHost, "Timeline Records", hist, maxVal, FrozenBrush(244, 63, 94));
        }

        private static void AddCompactHorizontalBar(StackPanel host, string label, int count, int maxVal, Brush barBrush)
        {
            Grid row = new Grid { Margin = new Thickness(0, 2, 0, 2) };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(114) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(42) });

            TextBlock lbl = WidgetTheme.MakeSingleLineText(label, 10.2, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            SetColumn(lbl, 0);
            row.Children.Add(lbl);

            Border track = new Border
            {
                Height = 9,
                CornerRadius = new CornerRadius(4),
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                VerticalAlignment = VerticalAlignment.Center,
                ClipToBounds = true
            };
            double ratio = maxVal > 0 ? WidgetTheme.ClampSafe((double)count / maxVal, 0.0, 1.0) : 0.0;
            Grid barGrid = new Grid();
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(Math.Max(0.02, ratio), GridUnitType.Star) });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(Math.Max(0.0, 1.0 - ratio), GridUnitType.Star) });
            Border fill = new Border
            {
                Background = barBrush,
                CornerRadius = new CornerRadius(3),
                Visibility = count > 0 ? Visibility.Visible : Visibility.Collapsed
            };
            SetColumn(fill, 0);
            barGrid.Children.Add(fill);
            track.Child = barGrid;
            SetColumn(track, 1);
            row.Children.Add(track);

            TextBlock valTxt = WidgetTheme.MakeSingleLineText(count.ToString(), 10.4, FontWeights.Bold, barBrush, WidgetTheme.FontMono);
            valTxt.HorizontalAlignment = HorizontalAlignment.Right;
            SetColumn(valTxt, 2);
            row.Children.Add(valTxt);

            host.Children.Add(row);
        }

        private UIElement BuildLineageCardBody()
        {
            StackPanel sp = new StackPanel { Margin = new Thickness(10, 6, 10, 8) };

            Grid topIds = new Grid { Margin = new Thickness(0, 0, 0, 4) };
            topIds.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.25, GridUnitType.Star) });
            topIds.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.75, GridUnitType.Star) });
            topIds.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.1, GridUnitType.Star) });

            _fValProcessName = AddMetricCell(topIds, 0, "Process Name:", "—", WidgetTheme.BrushTextPrimary);
            _fValPid = AddMetricCell(topIds, 1, "PID:", "—", WidgetTheme.BrushCyan);
            _fValPpid = AddMetricCell(topIds, 2, "Parent (PPID):", "—", WidgetTheme.BrushEmerald);
            sp.Children.Add(topIds);

            _fValExePath = AddKeyValRow(sp, "Executable Path:", "—", WidgetTheme.BrushTextPrimary, false);
            _fValCmdLine = AddKeyValRow(sp, "Command Line:", "—", WidgetTheme.BrushTextSecondary, false);
            _fValSigHash = AddKeyValRow(sp, "Sign & SHA-256:", "—", WidgetTheme.BrushCyan, false);
            return sp;
        }

        private UIElement BuildProvenanceCardBody()
        {
            StackPanel sp = new StackPanel { Margin = new Thickness(10, 6, 10, 8) };

            Grid topInst = new Grid { Margin = new Thickness(0, 0, 0, 4) };
            topInst.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            topInst.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            topInst.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.15, GridUnitType.Star) });

            _fValInstallDate = AddMetricCell(topInst, 0, "Installed Date:", "—", WidgetTheme.BrushEmerald);
            _fValInstallTime = AddMetricCell(topInst, 1, "Installed Time:", "—", WidgetTheme.BrushEmerald);
            _fValLastRun = AddMetricCell(topInst, 2, "Last Executed:", "—", WidgetTheme.BrushCyan);
            sp.Children.Add(topInst);

            _fValInstallAccount = AddKeyValRow(sp, "Installed By:", "—", WidgetTheme.BrushTextPrimary, false);
            _fValRunCount = AddKeyValRow(sp, "Execution Count:", "—", WidgetTheme.BrushAmber, false);
            _fValService = AddKeyValRow(sp, "Service / Role:", "—", WidgetTheme.BrushCyan, false);
            _fValWebSummary = AddKeyValRow(sp, "Website & Trigger:", "—", WidgetTheme.BrushEmerald, false);
            _fValAdId = AddKeyValRow(sp, "Ad & Creative ID:", "—", WidgetTheme.BrushAmber, false);
            _fValPageFrame = AddKeyValRow(sp, "Page / Ad Frame:", "—", WidgetTheme.BrushCyan, false);
            _fValServiceDesc = AddKeyValRow(sp, "Details:", "—", WidgetTheme.BrushTextSecondary, true);
            return sp;
        }

        private UIElement BuildBrowserUrlHistoryCardBody()
        {
            _browserUrlGrid = new DataGrid
            {
                BorderThickness = new Thickness(0),
                MaxHeight = 235
            };
            StyleSortableGrid(_browserUrlGrid);
            _browserUrlGrid.Columns.Add(WidgetTheme.MakeAutoCol("Visit Time", "VisitTimeLocal", true, 120, 155));
            _browserUrlGrid.Columns.Add(WidgetTheme.MakeAutoCol("Status", "StatusBadge", true, 92, 134));
            _browserUrlGrid.Columns.Add(WidgetTheme.MakeAutoCol("Website / URL Accessed", "Url", true, 165, 320));
            _browserUrlGrid.Columns.Add(WidgetTheme.MakeAutoCol("Ad & Ad ID", "AdAndIdSummary", true, 140, 300));
            _browserUrlGrid.Columns.Add(WidgetTheme.MakeAutoCol("Page Frame / Iframe", "PageFrameSummary", true, 145, 320));
            _browserUrlGrid.Columns.Add(WidgetTheme.MakeStarCol("Triggered Endpoint", "CorrelatedEndpoint", true, 140));
            AttachDossierGridContextMenu(_browserUrlGrid, "Browser");
            return _browserUrlGrid;
        }

        private UIElement BuildRegistryCardBody()
        {
            _registryGrid = new DataGrid
            {
                BorderThickness = new Thickness(0),
                MaxHeight = 220
            };
            StyleSortableGrid(_registryGrid);
            _registryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Category", "Category", false, 84, 140));
            _registryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Registry Key Path", "RegistryPath", true, 165, 340));
            _registryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Value", "ValueName", true, 72, 140));
            _registryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Modified", "LastModifiedLocal", true, 118, 152));
            _registryGrid.Columns.Add(WidgetTheme.MakeStarCol("Data / Target", "ValueData", true, 140));
            AttachDossierGridContextMenu(_registryGrid, "Registry");
            return _registryGrid;
        }

        private UIElement BuildHistoryCardBody()
        {
            _historyGrid = new DataGrid
            {
                BorderThickness = new Thickness(0),
                MaxHeight = 220
            };
            StyleSortableGrid(_historyGrid);
            _historyGrid.Columns.Add(WidgetTheme.MakeAutoCol("Execution / Event Time", "TimestampLocal", true, 130, 170));
            _historyGrid.Columns.Add(WidgetTheme.MakeAutoCol("Artifact Source", "Source", false, 112, 165));
            _historyGrid.Columns.Add(WidgetTheme.MakeStarCol("Execution / Session Detail", "Detail", true, 180));
            AttachDossierGridContextMenu(_historyGrid, "History");
            return _historyGrid;
        }

        private void AttachDossierGridContextMenu(DataGrid grid, string kind)
        {
            if (grid == null) return;
            grid.MouseRightButtonUp += delegate(object sender, MouseButtonEventArgs e)
            {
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

                object item = grid.SelectedItem;
                if (item == null) return;

                ContextMenu cm = WidgetTheme.MakeBlueTeamContextMenu();
                if (kind == "Registry")
                {
                    ForensicRegistryEntry reg = item as ForensicRegistryEntry;
                    if (reg != null)
                    {
                        cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Registry Key Path", WidgetTheme.BrushCyan, true, delegate
                        {
                            Clipboard.SetText(reg.RegistryPath ?? "");
                            if (_setFooterNotice != null) _setFooterNotice("Copied registry path -> " + (reg.RegistryPath ?? ""));
                        }));
                        cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Full Registry Entry (Key + Value + Data)", WidgetTheme.BrushTextPrimary, true, delegate
                        {
                            string line = string.Format("[{0}] {1} | {2} = {3} ({4})", reg.Category, reg.RegistryPath, reg.ValueName, reg.ValueData, reg.LastModifiedLocal);
                            Clipboard.SetText(line);
                            if (_setFooterNotice != null) _setFooterNotice("Copied full registry forensic record to clipboard.");
                        }));
                    }
                }
                else if (kind == "Browser")
                {
                    ForensicBrowserUrlEntry urlRow = item as ForensicBrowserUrlEntry;
                    if (urlRow != null)
                    {
                        cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Website / URL", WidgetTheme.BrushEmerald, true, delegate
                        {
                            Clipboard.SetText(urlRow.Url ?? "");
                            if (_setFooterNotice != null) _setFooterNotice("Copied URL to clipboard.");
                        }));
                        cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Full Web & Ad-Frame Forensic Row", WidgetTheme.BrushTextPrimary, true, delegate
                        {
                            string line = string.Format("{0} | {1} | {2} | Ad: {3} | Frame: {4} | Endpoint: {5}",
                                urlRow.VisitTimeLocal, urlRow.StatusBadge, urlRow.Url, urlRow.AdAndIdSummary, urlRow.PageFrameSummary, urlRow.CorrelatedEndpoint);
                            Clipboard.SetText(line);
                            if (_setFooterNotice != null) _setFooterNotice("Copied full web & frame forensic row to clipboard.");
                        }));
                    }
                }
                else
                {
                    ForensicHistoryEntry hist = item as ForensicHistoryEntry;
                    if (hist != null)
                    {
                        cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Execution Timeline Record", WidgetTheme.BrushCyan, true, delegate
                        {
                            string line = string.Format("{0} | [{1}] {2}", hist.TimestampLocal, hist.Source, hist.Detail);
                            Clipboard.SetText(line);
                            if (_setFooterNotice != null) _setFooterNotice("Copied execution timeline record to clipboard.");
                        }));
                    }
                }

                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Complete Process Forensic Dossier", WidgetTheme.BrushTextSecondary, _currentReport != null, delegate
                {
                    CopyCurrentDossier();
                }));
                if (_currentReport != null && _currentReport.ExecutableExists)
                {
                    cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Analyze Current Binary on VirusTotal", WidgetTheme.BrushCrimsonBright, true, delegate
                    {
                        OpenVirusTotalForCurrentBinary(null);
                    }));
                }

                cm.PlacementTarget = grid;
                cm.Placement = PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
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
                Margin = new Thickness(0, 1, 10, 1),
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
            sp.Children.Add(WidgetTheme.MakeSingleLineText(label, 9.8, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi));
            return sp;
        }

        // =========================================================================
        // PUBLIC WORKSPACE ACTIONS & TARGET QUERYING
        // =========================================================================
        private void AddViewpointButton(StackPanel host, string key, string label, string tooltip)
        {
            Button btn = WidgetTheme.MakeTacticalButton(label, WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            btn.MinHeight = 22;
            btn.Margin = new Thickness(0, 0, 3, 0);
            btn.ToolTip = tooltip;
            btn.Click += delegate { SwitchViewpoint(key); };
            _viewpointBtns[key] = btn;
            host.Children.Add(btn);
        }

        private static string NormalizeViewpointName(string raw)
        {
            if (string.Equals(raw, ViewWaterfall, StringComparison.OrdinalIgnoreCase)) return ViewWaterfall;
            if (string.Equals(raw, ViewHostCoreOrbit, StringComparison.OrdinalIgnoreCase)) return ViewHostCoreOrbit;
            return ViewTieredFlow;
        }

        private void SyncViewpointButtonsVisual()
        {
            foreach (KeyValuePair<string, Button> kv in _viewpointBtns)
            {
                bool active = string.Equals(kv.Key, _activeViewpoint, StringComparison.OrdinalIgnoreCase);
                string label = kv.Key == ViewWaterfall ? "⇣ Waterfall"
                    : (kv.Key == ViewHostCoreOrbit ? "◎ Host Core Orbit" : "⇄ Tiered Flow");
                Button styled = active
                    ? WidgetTheme.MakeTacticalButton(label, BrushGoldSelect, FrozenAlphaBrush(42, 250, 204, 21), BrushGoldSelect, new Thickness(7, 2, 7, 2))
                    : WidgetTheme.MakeTacticalButton(label, WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
                kv.Value.Template = styled.Template;
                kv.Value.Foreground = active ? BrushGoldSelect : WidgetTheme.BrushTextSecondary;
            }
        }

        private void SaveCustomPositionForActiveViewpoint(string nodeId, Point pt)
        {
            if (string.IsNullOrEmpty(nodeId)) return;
            _customGraphNodePositions[_activeViewpoint + "|" + nodeId] = pt;
        }

        public void SwitchViewpoint(string viewpointKey)
        {
            string norm = NormalizeViewpointName(viewpointKey);
            _activeViewpoint = norm;
            ClearNodeSelection();
            SyncViewpointButtonsVisual();

            if (_camera != null) _camera.AutoFit = true;
            if (_currentReport != null)
            {
                RenderTopDownFlowGraph(_currentReport);
                if (_camera != null) _camera.FitToBounds(true);
            }
            if (_refreshPopoutGraphCallback != null)
            {
                _refreshPopoutGraphCallback();
            }
        }

        public void ResetMapToDefault()
        {
            _activeViewpoint = ViewTieredFlow;
            _customGraphNodePositions.Clear();
            _customGraphNodeSizes.Clear();
            _collapsedNodeIds.Clear();
            _collapsedIsolatedIds.Clear();
            ClearNodeSelection();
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
                RenderTopDownFlowGraph(_currentReport);
            }
            if (_camera != null)
            {
                _camera.FitToBounds(true);
            }
            if (_refreshPopoutGraphCallback != null)
            {
                _refreshPopoutGraphCallback();
            }
            if (_setFooterNotice != null)
            {
                _setFooterNotice("Reset Traffic Analysis map to default view (Tiered Flow, all cards expanded & auto-fitted).");
            }
        }

        public void AutoSizeAllCardsNow()
        {
            _savedDockWidth = DefaultDockWidth;
            if (!_isDockVisible)
            {
                SetRightDockVisible(true);
            }
            else
            {
                _dockColDef.Width = new GridLength(DefaultDockWidth);
            }
            SavePersistedDockPreferences();
            ResetMapToDefault();
        }

        public VirusTotalWindow OpenVirusTotalForCurrentBinary(VirusTotalReport preloadedShowcase)
        {
            if (preloadedShowcase != null)
            {
                VirusTotalWindow demoWin = new VirusTotalWindow(_ownerWindow, preloadedShowcase.FilePath, preloadedShowcase);
                demoWin.Show();
                return demoWin;
            }

            if (_currentReport == null || string.IsNullOrEmpty(_currentReport.ExecutablePath) || !_currentReport.ExecutableExists)
            {
                if (_setFooterNotice != null)
                {
                    _setFooterNotice("Select a process with an on-disk executable binary first to analyze on VirusTotal.");
                }
                return null;
            }

            VirusTotalWindow vtWin = new VirusTotalWindow(_ownerWindow, _currentReport.ExecutablePath, null);
            vtWin.Show();
            vtWin.Activate();
            return vtWin;
        }

        public bool SimulatePopoutDragFirstNodeForVerification(double dx, double dy)
        {
            if (_activePopoutWin == null || !_activePopoutWin.IsLoaded || _lastPopoutInteractiveNodeCount <= 0)
                return false;
            foreach (KeyValuePair<string, Rect> kv in new List<KeyValuePair<string, Rect>>(_liveNodeRects))
            {
                if (string.Equals(kv.Key, "__placeholder__", StringComparison.OrdinalIgnoreCase)) continue;
                if (IsNodeHiddenByCollapse(kv.Key)) continue;
                Rect r = kv.Value;
                Rect moved = new Rect(Math.Round(r.Left + dx), Math.Round(r.Top + dy), r.Width, r.Height);
                SetGraphNodePosition(kv.Key, moved);
                SaveCustomPositionForActiveViewpoint(kv.Key, new Point(moved.Left, moved.Top));
                PositionAllPortPlusBadges();
                if (_currentReport != null) RedrawGraphEdges(_currentReport);
                if (_refreshPopoutGraphCallback != null) _refreshPopoutGraphCallback();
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
            Action syncPopout = null;

            MapViewportCamera popCam = null;
            popCam = new MapViewportCamera(
                delegate
                {
                    double minX = double.MaxValue, minY = double.MaxValue, maxX = double.MinValue, maxY = double.MinValue;
                    int cnt = 0;
                    foreach (KeyValuePair<string, Rect> kv in popRects)
                    {
                        if (IsNodeHiddenByCollapse(kv.Key)) continue;
                        cnt++;
                        Rect r = kv.Value;
                        if (r.Left < minX) minX = r.Left;
                        if (r.Top - 20.0 < minY) minY = r.Top - 20.0;
                        if (r.Right > maxX) maxX = r.Right;
                        if (r.Bottom + 24.0 > maxY) maxY = r.Bottom + 24.0;
                    }
                    if (_activeViewpoint == ViewHostCoreOrbit && cnt > 0)
                    {
                        minX = Math.Min(minX, 130.0);
                        minY = Math.Min(minY, 24.0);
                        maxX = Math.Max(maxX, 1390.0);
                        maxY = Math.Max(maxY, 1015.0);
                    }
                    else if (_activeViewpoint == ViewTieredFlow && cnt > 0)
                    {
                        minY = Math.Min(minY, 4.0);
                    }
                    if (cnt == 0 || minX >= maxX) return new Rect(0, 0, 760, 240);
                    return new Rect(minX, minY, Math.Max(180.0, maxX - minX), Math.Max(90.0, maxY - minY));
                },
                delegate(Rect worldBox, bool additive)
                {
                    OnMarqueeSelectionCompleted(worldBox, additive);
                    if (syncPopout != null) syncPopout();
                },
                delegate
                {
                    OnEmptyCanvasClicked();
                    if (syncPopout != null) syncPopout();
                },
                delegate { if (popCam != null) popCam.FitToBounds(true); });
            popCam.BindZoomReadoutButton(popZoomBtn);

            StackPanel hdrCtrls = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            // Viewpoint switcher pills directly inside the Full Screen Traffic Analysis header!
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

            Button popExpandAllBtn = WidgetTheme.MakeTacticalButton("Expand All", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            popExpandAllBtn.MinHeight = 22;
            popExpandAllBtn.Margin = new Thickness(0, 0, 4, 0);
            popExpandAllBtn.ToolTip = "Expand all tucked branches and cards";
            popExpandAllBtn.Click += delegate
            {
                if (_collapsedNodeIds.Count > 0 || _collapsedIsolatedIds.Count > 0)
                {
                    _collapsedNodeIds.Clear();
                    _collapsedIsolatedIds.Clear();
                    SyncCollapsedGraphVisibility();
                    popCam.FitToBounds(true);
                }
            };
            hdrCtrls.Children.Add(popExpandAllBtn);

            Button popResetBtn = WidgetTheme.MakeTacticalButton("↺ Reset Default", WidgetTheme.BrushAmberBright, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
            popResetBtn.MinHeight = 22;
            popResetBtn.Margin = new Thickness(0, 0, 6, 0);
            popResetBtn.ToolTip = "Reset Flow Map to default Tiered Flow view, expand all folded cards, and restore default card sizes & positions";
            popResetBtn.Click += delegate
            {
                popCam.MarqueeModeEnabled = false;
                Button normalMarq = WidgetTheme.MakeTacticalButton("⬚ Select", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2, 7, 2));
                popMarqueeBtn.Template = normalMarq.Template;
                popMarqueeBtn.Foreground = WidgetTheme.BrushTextSecondary;
                popCam.AutoFit = true;
                ResetMapToDefault();
                popCam.FitToBounds(true);
            };
            hdrCtrls.Children.Add(popResetBtn);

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

            // Floating Multi-Selection Action Bar inside Full Screen Window
            TextBlock popSelCountTxt = WidgetTheme.MakeSingleLineText("1 selected", 10.4, FontWeights.Bold, BrushGoldSelect, WidgetTheme.FontMono);
            popSelCountTxt.Margin = new Thickness(2, 0, 8, 0);
            popSelCountTxt.VerticalAlignment = VerticalAlignment.Center;

            Button popIsoBtn = WidgetTheme.MakeTacticalButton("Isolate", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(7, 2, 7, 2));
            popIsoBtn.MinHeight = 21;
            popIsoBtn.Margin = new Thickness(0, 0, 4, 0);

            Button popInspectBtn = WidgetTheme.MakeTacticalButton("Inspect", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(7, 2, 7, 2));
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
            popCollapseBtn.Click += delegate { CollapseSelectedNodes(); if (syncPopout != null) syncPopout(); };

            Button popClearSelBtn = WidgetTheme.MakeTacticalButton("✕", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(6, 2, 6, 2));
            popClearSelBtn.MinHeight = 21;
            popClearSelBtn.Click += delegate { ClearNodeSelection(); if (syncPopout != null) syncPopout(); };

            StackPanel popSelRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            popSelRow.Children.Add(popSelCountTxt);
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
            legWrap.Children.Add(MakeLegendSwatch(Color.FromRgb(245, 158, 11), "Source / Parent"));
            legWrap.Children.Add(MakeLegendSwatch(Color.FromRgb(225, 29, 72), "Investigated Process"));
            legWrap.Children.Add(MakeLegendSwatch(Color.FromRgb(16, 185, 129), "Website Visited"));
            legWrap.Children.Add(MakeLegendSwatch(Color.FromRgb(234, 179, 8), "Ad / Iframe"));
            legWrap.Children.Add(MakeLegendSwatch(Color.FromRgb(139, 92, 246), "Registry"));
            legWrap.Children.Add(MakeLegendSwatch(Color.FromRgb(234, 88, 12), "Child Binary"));
            legWrap.Children.Add(MakeLegendSwatch(Color.FromRgb(244, 63, 94), "Blocked"));
            legWrap.Children.Add(MakeLegendSwatch(Color.FromRgb(56, 189, 248), "Allowed / FVEY"));
            legStrip.Child = legWrap;
            SetRow(legStrip, 1);
            bodyGrid.Children.Add(legStrip);
            bodyCard.Child = bodyGrid;

            LiveMapPopoutWindow win = null;

            popIsoBtn.Click += delegate
            {
                _isolateSelectedSubgraph = !_isolateSelectedSubgraph;
                UpdateSelectionVisuals();
                if (syncPopout != null) syncPopout();
            };

            popInspectBtn.Click += delegate
            {
                string id = _primarySelectedNodeId;
                if (string.IsNullOrEmpty(id))
                {
                    foreach (string s in _selectedNodeIds) { id = s; break; }
                }
                ForensicGraphNode fn;
                if (!string.IsNullOrEmpty(id) && _graphNodeLookup.TryGetValue(id, out fn) && win != null)
                {
                    OpenForensicNodeModalInPopout(win, fn);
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

            syncPopout = delegate
            {
                if (win != null && win.IsMouseCaptureWithin) return;
                syncPopViewButtons();
                if (win != null)
                {
                    string procTitle = (_currentReport != null && !string.IsNullOrEmpty(_currentReport.ProcessName))
                        ? (_currentReport.ProcessName + " · PID " + _currentReport.ProcessId)
                        : "Process Flow";
                    win.SetHeaderTitle("Traffic Analysis Flow Map (" + procTitle + " · " + _activeViewpoint + ")");
                }
                RenderInteractivePopoutForensicsStage(win, popCam, popRects, updatePopSelUi);
                updatePopSelUi();
                if (popCam.AutoFit)
                {
                    popCam.FitToBounds(false);
                }
            };
            _refreshPopoutGraphCallback = syncPopout;

            string titleLabel = (_currentReport != null && !string.IsNullOrEmpty(_currentReport.ProcessName))
                ? ("Traffic Analysis Flow Graph — " + _currentReport.ProcessName + " (PID " + _currentReport.ProcessId + ")")
                : "Traffic Analysis Flow Graph";

            win = new LiveMapPopoutWindow(
                _baseDir,
                titleLabel,
                hdrCtrls,
                bodyCard,
                delegate(bool isManualSync)
                {
                    if (isManualSync && _currentReport != null && _requestInvestigation != null)
                    {
                        _requestInvestigation(_currentReport.ProcessId, _currentReport.ProcessName, _currentReport.ExecutablePath);
                    }
                    else
                    {
                        syncPopout();
                    }
                },
                delegate(KeyEventArgs ke)
                {
                    if (ke.Key == Key.Escape && (_selectedNodeIds.Count > 0 || _isolateSelectedSubgraph))
                    {
                        ClearNodeSelection();
                        syncPopout();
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
                    _refreshPopoutGraphCallback = null;
                    _lastPopoutInteractiveNodeCount = 0;
                }
            };

            _activePopoutWin = win;
            syncPopout();
            win.Show();
            win.Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(delegate
            {
                popCam.FitToBounds(false);
            }));
            return win;
        }

        private void OpenForensicNodeModalInPopout(LiveMapPopoutWindow popWin, ForensicGraphNode node)
        {
            if (popWin == null || node == null) return;
            Brush bg, border, titleFg, subFg, calloutFg;
            CornerRadius rad;
            ResolveForensicNodePalette(node, out bg, out border, out titleFg, out subFg, out calloutFg, out rad);

            string body = !string.IsNullOrEmpty(node.FullDetailsText)
                ? node.FullDetailsText
                : ((node.DetailLine1 ?? "") + "\n" + (node.DetailLine2 ?? ""));

            string actLabel = null;
            Action act = null;
            if (node.Pid > 0 && node.Kind != "Target" && _requestInvestigation != null)
            {
                int pivPid = node.Pid;
                string pivName = node.Title ?? "";
                int pr = pivName.IndexOf('(');
                if (pr > 0) pivName = pivName.Substring(0, pr).Trim();
                actLabel = "Pivot to " + pivName + " (PID " + pivPid + ")";
                act = delegate
                {
                    SetSearchTargetDisplay(pivPid, pivName, "");
                    _requestInvestigation(pivPid, pivName, "");
                };
            }

            popWin.ShowNodeInspectionModal(
                node.Callout ?? "TRAFFIC ANALYSIS FLOW CARD",
                node.Title ?? "—",
                node.Subtitle ?? "",
                body,
                bg,
                border,
                subFg,
                calloutFg,
                actLabel,
                act);
        }

        private void RenderInteractivePopoutForensicsStage(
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

            if (_currentReport == null || _currentReport.GraphNodes == null || _currentReport.GraphNodes.Count == 0)
            {
                return;
            }

            RenderActiveViewpointBackdropsOn(targetCam.BackdropLayer, _currentReport);

            Dictionary<string, Border> popBoxes = new Dictionary<string, Border>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, PortPlusBadgeInfo> popPortBadges = new Dictionary<string, PortPlusBadgeInfo>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> focusSet = (_isolateSelectedSubgraph && _selectedNodeIds.Count > 0)
                ? BuildIsolatedConnectedNodeSet()
                : null;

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
                ForensicGraphNode n = _currentReport.GraphNodes[i];
                if (n == null || string.IsNullOrEmpty(n.Id) || IsNodeHiddenByCollapse(n.Id)) continue;
                Rect r;
                if (!_liveNodeRects.TryGetValue(n.Id, out r)) continue;
                targetRects[n.Id] = r;

                string capturedId = n.Id;
                ForensicGraphNode capturedNode = n;

                if (_collapsedIsolatedIds.Contains(n.Id))
                {
                    Border pillBox = new Border
                    {
                        Width = r.Width,
                        Height = 30.0,
                        Background = BrushGoldPortFill,
                        BorderBrush = BrushGoldSelect,
                        BorderThickness = new Thickness(1.6),
                        CornerRadius = new CornerRadius(15),
                        Padding = new Thickness(10, 3, 10, 3),
                        Cursor = Cursors.Hand,
                        ToolTip = "Isolated collapsed probe: " + (n.Title ?? n.Id) + " — Click [+] to expand"
                    };
                    StackPanel isoRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
                    isoRow.Children.Add(WidgetTheme.MakeSingleLineText("+  ", 12.0, FontWeights.Bold, BrushGoldSelect, WidgetTheme.FontMono));
                    isoRow.Children.Add(WidgetTheme.MakeSingleLineText(n.Title ?? "Collapsed Probe", 10.6, FontWeights.SemiBold, Brushes.White, WidgetTheme.FontMono));
                    pillBox.Child = isoRow;
                    pillBox.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
                    {
                        e.Handled = true;
                        _collapsedIsolatedIds.Remove(capturedId);
                        if (_currentReport != null) RenderTopDownFlowGraph(_currentReport);
                        if (_refreshPopoutGraphCallback != null) _refreshPopoutGraphCallback();
                    };
                    Canvas.SetLeft(pillBox, r.Left);
                    Canvas.SetTop(pillBox, r.Top);
                    targetCam.NodeLayer.Children.Add(pillBox);
                    popBoxes[n.Id] = pillBox;
                    _lastPopoutInteractiveNodeCount++;
                    continue;
                }

                Brush bg, border, titleFg, subFg, calloutFg;
                CornerRadius rad;
                ResolveForensicNodePalette(n, out bg, out border, out titleFg, out subFg, out calloutFg, out rad);
                double normalThick = n.Kind == "Target" ? 2.0 : 1.4;
                bool isSel = _selectedNodeIds.Contains(n.Id);

                Border box = new Border
                {
                    Width = r.Width,
                    Height = r.Height,
                    Background = bg,
                    BorderBrush = isSel ? BrushGoldSelect : border,
                    BorderThickness = new Thickness(isSel ? 2.4 : normalThick),
                    CornerRadius = rad,
                    Padding = new Thickness(0),
                    ClipToBounds = true,
                    Cursor = Cursors.Hand,
                    Opacity = (focusSet == null || focusSet.Contains(n.Id)) ? 1.0 : 0.22,
                    ToolTip = "Drag to move (8px magnetic snap) · Click to select/inspect · Ctrl+Click multi-select · [−] tucks into [+] port · Right-click for forensic actions"
                };

                bool isPointerDown = false;
                bool hasDragged = false;
                bool wasAlreadySingleSelected = false;
                Point downVpPt = new Point();
                Point dragStartWorldPt = new Point();
                Dictionary<string, Rect> groupStartRects = new Dictionary<string, Rect>(StringComparer.OrdinalIgnoreCase);
                bool canPivot = (n.Pid > 0 && n.Kind != "Target" && _requestInvestigation != null);
                int pivotPid = n.Pid;
                string pivotTitle = n.Title ?? "";

                box.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
                {
                    e.Handled = true;
                    bool ctrlHeld = (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control;
                    bool shiftHeld = (Keyboard.Modifiers & ModifierKeys.Shift) == ModifierKeys.Shift;

                    if (e.ClickCount == 2)
                    {
                        isPointerDown = false;
                        if (canPivot)
                        {
                            string cleanName = pivotTitle;
                            int paren = cleanName.IndexOf('(');
                            if (paren > 0) cleanName = cleanName.Substring(0, paren).Trim();
                            SetSearchTargetDisplay(pivotPid, cleanName, "");
                            _requestInvestigation(pivotPid, cleanName, "");
                        }
                        else if (popWin != null)
                        {
                            OpenForensicNodeModalInPopout(popWin, capturedNode);
                        }
                        return;
                    }

                    if (ctrlHeld || shiftHeld)
                    {
                        if (_selectedNodeIds.Contains(capturedId))
                        {
                            _selectedNodeIds.Remove(capturedId);
                            if (string.Equals(_primarySelectedNodeId, capturedId, StringComparison.OrdinalIgnoreCase))
                                _primarySelectedNodeId = null;
                        }
                        else
                        {
                            _selectedNodeIds.Add(capturedId);
                            _primarySelectedNodeId = capturedId;
                        }
                        UpdateSelectionVisuals();
                        if (_refreshPopoutGraphCallback != null) _refreshPopoutGraphCallback();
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
                    ComputeMagneticNodeSnap(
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
                        SetGraphNodePosition(kv.Key, moved);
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
                        ? BuildIsolatedConnectedNodeSet()
                        : null;
                    DrawEdgesOnCanvas(targetCam.EdgeLayer, _currentReport, targetRects, curFocus);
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
                                SaveCustomPositionForActiveViewpoint(movedId, new Point(mr.Left, mr.Top));
                            }
                        }
                        PositionAllPortPlusBadges();
                        RedrawGraphEdges(_currentReport);
                    }
                    else if (wasAlreadySingleSelected && !targetCam.MarqueeModeEnabled && popWin != null)
                    {
                        OpenForensicNodeModalInPopout(popWin, capturedNode);
                    }
                };

                box.MouseRightButtonDown += delegate(object s, MouseButtonEventArgs e) { e.Handled = true; };
                box.MouseRightButtonUp += delegate(object s, MouseButtonEventArgs e)
                {
                    e.Handled = true;
                    OpenNodeCollapseExpandContextMenu(capturedNode, box, popWin);
                };

                Grid cardHost = new Grid();
                Grid inner = new Grid { Margin = new Thickness(10, 5, 8, 5), ClipToBounds = true };
                inner.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                inner.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

                Grid topHdr = new Grid();
                topHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                topHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                StackPanel hdrTextCol = new StackPanel();
                if (!string.IsNullOrEmpty(n.Callout))
                {
                    hdrTextCol.Children.Add(WidgetTheme.MakeSingleLineText(n.Callout.ToUpperInvariant(), 8.5, FontWeights.Bold, calloutFg, WidgetTheme.FontMono));
                }
                TextBlock tTitle = WidgetTheme.MakeSingleLineText(n.Title ?? "—", 11.4, FontWeights.Bold, titleFg, WidgetTheme.FontMono);
                hdrTextCol.Children.Add(tTitle);
                SetColumn(hdrTextCol, 0);
                topHdr.Children.Add(hdrTextCol);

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
                    Margin = new Thickness(6, 0, 0, 0),
                    VerticalAlignment = VerticalAlignment.Top,
                    Cursor = Cursors.Hand,
                    ToolTip = "Collapse into glowing [+] connector port",
                    Child = collapseGlyph
                };
                Brush normalBorder = border;
                collapseBtn.MouseEnter += delegate { collapseBtn.BorderBrush = normalBorder; collapseGlyph.Foreground = Brushes.White; };
                collapseBtn.MouseLeave += delegate { collapseBtn.BorderBrush = WidgetTheme.BrushBorder; collapseGlyph.Foreground = WidgetTheme.BrushTextSecondary; };
                collapseBtn.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
                {
                    e.Handled = true;
                    CollapseGraphNodeLeg(capturedId);
                };
                collapseBtn.MouseLeftButtonUp += delegate(object s, MouseButtonEventArgs e) { e.Handled = true; };
                SetColumn(collapseBtn, 1);
                topHdr.Children.Add(collapseBtn);

                SetRow(topHdr, 0);
                inner.Children.Add(topHdr);

                StackPanel detailStack = new StackPanel { VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 1.5, 4, 0) };
                bool startTall = r.Height >= 88.0;
                TextBlock tSub = null, d1 = null, d2 = null;
                if (!string.IsNullOrEmpty(n.Subtitle))
                {
                    tSub = WidgetTheme.MakeSingleLineText(n.Subtitle, 10.2, FontWeights.SemiBold, subFg, WidgetTheme.FontUi);
                    if (startTall) tSub.TextWrapping = TextWrapping.Wrap;
                    detailStack.Children.Add(tSub);
                }
                if (!string.IsNullOrEmpty(n.DetailLine1))
                {
                    d1 = WidgetTheme.MakeSingleLineText(n.DetailLine1, 9.8, FontWeights.Normal, FrozenBrush(168, 184, 202), WidgetTheme.FontMono);
                    if (startTall) d1.TextWrapping = TextWrapping.Wrap;
                    detailStack.Children.Add(d1);
                }
                if (!string.IsNullOrEmpty(n.DetailLine2))
                {
                    d2 = WidgetTheme.MakeSingleLineText(n.DetailLine2, 9.8, FontWeights.Normal, FrozenBrush(142, 160, 180), WidgetTheme.FontMono);
                    if (startTall) d2.TextWrapping = TextWrapping.Wrap;
                    detailStack.Children.Add(d2);
                }
                SetRow(detailStack, 1);
                inner.Children.Add(detailStack);
                cardHost.Children.Add(inner);

                // Corner resize grip inside Full Screen
                Grid cornerResizeHost = new Grid
                {
                    Width = 13,
                    Height = 13,
                    HorizontalAlignment = HorizontalAlignment.Right,
                    VerticalAlignment = VerticalAlignment.Bottom
                };
                cornerResizeHost.Children.Add(new TextBlock
                {
                    Text = "◢",
                    FontFamily = WidgetTheme.FontMono,
                    FontSize = 8.5,
                    FontWeight = FontWeights.Bold,
                    Foreground = subFg,
                    Opacity = 0.55,
                    HorizontalAlignment = HorizontalAlignment.Right,
                    VerticalAlignment = VerticalAlignment.Bottom,
                    Margin = new Thickness(0, 0, 2, 1),
                    IsHitTestVisible = false
                });
                Thumb cornerThumb = new Thumb
                {
                    Opacity = 0.01,
                    Background = Brushes.Transparent,
                    Cursor = Cursors.SizeNWSE,
                    ToolTip = "Drag corner to resize card"
                };
                double rawW = r.Width;
                double rawH = r.Height;
                cornerThumb.DragStarted += delegate
                {
                    targetCam.AutoFit = false;
                    _camera.AutoFit = false;
                    Rect cr = targetRects[capturedId];
                    rawW = cr.Width;
                    rawH = cr.Height;
                    Panel.SetZIndex(box, 110);
                };
                cornerThumb.DragDelta += delegate(object s, DragDeltaEventArgs e)
                {
                    rawW = WidgetTheme.ClampSafe(rawW + e.HorizontalChange, 150.0, 960.0);
                    rawH = WidgetTheme.ClampSafe(rawH + e.VerticalChange, 38.0, 560.0);
                    double nw = Math.Round(rawW);
                    double nh = Math.Round(rawH);
                    box.Width = nw;
                    box.Height = nh;
                    Rect cr = targetRects[capturedId];
                    Rect nextR = new Rect(cr.Left, cr.Top, nw, nh);
                    targetRects[capturedId] = nextR;
                    ResizeGraphNodeCard(capturedId, nw, nh);
                    bool wrap = nh >= 84.0;
                    if (tSub != null) tSub.TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap;
                    if (d1 != null) d1.TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap;
                    if (d2 != null) d2.TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap;
                    positionPopBadges();
                    DrawEdgesOnCanvas(targetCam.EdgeLayer, _currentReport, targetRects, focusSet);
                };
                cornerThumb.DragCompleted += delegate
                {
                    Panel.SetZIndex(box, 20);
                };
                cornerResizeHost.Children.Add(cornerThumb);
                cardHost.Children.Add(cornerResizeHost);

                box.Child = cardHost;
                Canvas.SetLeft(box, r.Left);
                Canvas.SetTop(box, r.Top);
                Panel.SetZIndex(box, 20);
                targetCam.NodeLayer.Children.Add(box);
                popBoxes[n.Id] = box;
                _lastPopoutInteractiveNodeCount++;

                // Check if this visible parent card has folded child legs -> render glowing [+] / [+N] port badge!
                PortPlusBadgeInfo mainPort;
                if (_portPlusBadges.TryGetValue(n.Id, out mainPort) && mainPort != null && mainPort.Pill != null && mainPort.Pill.Visibility == Visibility.Visible)
                {
                    TextBlock portPlusTxt = WidgetTheme.MakeSingleLineText(mainPort.Label.Text, 11.2, FontWeights.Bold, BrushGoldSelect, WidgetTheme.FontMono);
                    portPlusTxt.HorizontalAlignment = HorizontalAlignment.Center;
                    Border innerGold = new Border
                    {
                        Background = BrushGoldPortFill,
                        BorderBrush = BrushGoldSelect,
                        BorderThickness = new Thickness(1.6),
                        CornerRadius = new CornerRadius(10),
                        Padding = new Thickness(7, 1, 7, 1.5),
                        MinWidth = 22,
                        Child = portPlusTxt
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
                    outerGlow.MouseRightButtonDown += delegate(object s, MouseButtonEventArgs e) { e.Handled = true; };
                    outerGlow.MouseRightButtonUp += delegate(object s, MouseButtonEventArgs e)
                    {
                        e.Handled = true;
                        OpenNodeCollapseExpandContextMenu(capturedNode, outerGlow, popWin);
                    };
                    Panel.SetZIndex(outerGlow, 85);
                    targetCam.NodeLayer.Children.Add(outerGlow);
                    popPortBadges[n.Id] = new PortPlusBadgeInfo
                    {
                        Pill = outerGlow,
                        Label = portPlusTxt,
                        HorizontalPort = mainPort.HorizontalPort
                    };
                }
            }

            positionPopBadges();
            DrawEdgesOnCanvas(targetCam.EdgeLayer, _currentReport, targetRects, focusSet);
        }

        public void SetSearchTargetDisplay(int pid, string processDisplay, string processPath)
        {
            _suppressManualAutoQuery = true;
            _manualBox.Text = pid > 0
                ? string.Format("{0} ({1})", processDisplay ?? "Process", pid)
                : (processDisplay ?? processPath ?? "");
            _suppressManualAutoQuery = false;
        }

        private void TriggerAutoQueryFromManualBox()
        {
            string raw = (_manualBox.Text ?? "").Trim();
            if (string.IsNullOrEmpty(raw)) return;

            int parsedPid = 0;
            string procHint = raw;
            string pathHint = "";

            int openParen = raw.LastIndexOf('(');
            int closeParen = raw.LastIndexOf(')');
            if (openParen > 0 && closeParen > openParen)
            {
                string inside = raw.Substring(openParen + 1, closeParen - openParen - 1).Trim();
                if (int.TryParse(inside, out parsedPid))
                {
                    procHint = raw.Substring(0, openParen).Trim();
                }
            }
            else if (int.TryParse(raw, out parsedPid))
            {
                procHint = "";
            }
            else if (raw.Contains("\\") || raw.Contains("/"))
            {
                pathHint = raw.Trim('"');
                procHint = System.IO.Path.GetFileName(pathHint);
            }

            if (_requestInvestigation != null)
            {
                _requestInvestigation(parsedPid, procHint, pathHint);
            }
        }

        public void RefreshTargetCombo(TelemetrySnapshot snapshot)
        {
            if (_targetCombo == null || snapshot == null || _targetCombo.IsDropDownOpen) return;

            List<ForensicTargetOption> opts = new List<ForensicTargetOption>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            opts.Add(new ForensicTargetOption { Pid = 0, ProcessName = "", ProcessPath = "", Display = "— Select an active or blocked process —" });

            if (snapshot.ActiveConnections != null)
            {
                for (int i = 0; i < snapshot.ActiveConnections.Count; i++)
                {
                    ConnectionRecord c = snapshot.ActiveConnections[i];
                    if (c == null || string.IsNullOrEmpty(c.ProcessDisplay)) continue;
                    string key = c.ProcessId + "|" + c.ProcessDisplay;
                    if (!seen.Add(key)) continue;
                    opts.Add(new ForensicTargetOption
                    {
                        Pid = c.ProcessId,
                        ProcessName = c.ProcessDisplay,
                        ProcessPath = c.ProcessPath,
                        Display = string.Format("[LIVE] {0} (PID {1})", c.ProcessDisplay, c.ProcessId)
                    });
                }
            }

            if (snapshot.RecentBlockedEvents != null)
            {
                for (int i = 0; i < snapshot.RecentBlockedEvents.Count; i++)
                {
                    FirewallEventRecord b = snapshot.RecentBlockedEvents[i];
                    if (b == null || string.IsNullOrEmpty(b.ProcessDisplay) || b.ProcessDisplay.StartsWith("Quick Block", StringComparison.OrdinalIgnoreCase)) continue;
                    string key = b.ProcessId + "|" + b.ProcessDisplay;
                    if (!seen.Add(key)) continue;
                    opts.Add(new ForensicTargetOption
                    {
                        Pid = b.ProcessId,
                        ProcessName = b.ProcessDisplay,
                        ProcessPath = b.ProcessPath,
                        Display = string.Format("[BLOCKED] {0} (PID {1})", b.ProcessDisplay, b.ProcessId)
                    });
                }
            }

            if (_targetCombo.Items.Count == opts.Count) return;

            _comboUpdating = true;
            try
            {
                _targetCombo.Items.Clear();
                for (int i = 0; i < opts.Count; i++)
                {
                    _targetCombo.Items.Add(opts[i]);
                }
                _targetCombo.SelectedIndex = 0;
            }
            finally
            {
                _comboUpdating = false;
            }
        }

        public void ApplyReport(ProcessForensicReport rep)
        {
            if (rep == null) return;
            bool changedTarget = _currentReport == null ||
                _currentReport.ProcessId != rep.ProcessId ||
                !string.Equals(_currentReport.ProcessName ?? "", rep.ProcessName ?? "", StringComparison.OrdinalIgnoreCase);
            if (changedTarget)
            {
                _collapsedNodeIds.Clear();
                _collapsedIsolatedIds.Clear();
                _customGraphNodeSizes.Clear();
                _customGraphNodePositions.Clear();
                _selectedNodeIds.Clear();
                _primarySelectedNodeId = null;
                _isolateSelectedSubgraph = false;
                if (_camera != null) _camera.AutoFit = true;
            }
            _currentReport = rep;

            _fValProcessName.Text = string.Format("{0}  [{1}]", rep.ProcessName ?? "—", rep.ProcessStatus ?? "—");
            _fValPid.Text = rep.ProcessId.ToString();
            _fValPpid.Text = rep.ParentProcessDisplay ?? rep.ParentProcessId.ToString();

            string existsTag = rep.ExecutableExists ? " [Verified on Disk]" : "";
            _fValExePath.Text = (rep.ExecutablePath ?? "—") + existsTag;
            _fValExePath.ToolTip = rep.ExecutablePath;

            _fValCmdLine.Text = string.IsNullOrEmpty(rep.CommandLine) ? "—" : rep.CommandLine;
            _fValCmdLine.ToolTip = rep.CommandLine;

            string shaShort = (!string.IsNullOrEmpty(rep.Sha256Hash) && rep.Sha256Hash.Length >= 24)
                ? (rep.Sha256Hash.Substring(0, 24) + "…")
                : (rep.Sha256Hash ?? "—");
            _fValSigHash.Text = string.Format("{0}  ·  SHA256: {1}", rep.SignatureSummary ?? "—", shaShort);
            _fValSigHash.ToolTip = string.Format("Version: {0}\nSignature: {1}\nSHA-256: {2}", rep.FileVersion, rep.SignatureSummary, rep.Sha256Hash);

            _fValInstallDate.Text = rep.InstallDate ?? "Unknown";
            _fValInstallTime.Text = rep.InstallTime ?? "Unknown";
            _fValInstallAccount.Text = string.Format("{0}  ({1})", rep.InstalledByAccount ?? "Unknown", rep.InstallSourceNote ?? "Metadata");
            _fValInstallAccount.ToolTip = _fValInstallAccount.Text;

            _fValRunCount.Text = rep.RunCountSummary ?? "0";
            _fValRunCount.ToolTip = rep.RunCountSummary;
            _fValLastRun.Text = rep.LastExecutedLocal ?? "Unknown";

            _fValService.Text = rep.AssociatedService ?? "None";
            _fValService.ToolTip = rep.AssociatedService;

            if (!string.IsNullOrEmpty(rep.WebsiteVisitedSummary))
            {
                string trig = !string.IsNullOrEmpty(rep.WebTriggerSummary) ? ("  ->  " + rep.WebTriggerSummary) : "";
                _fValWebSummary.Text = rep.WebsiteVisitedSummary + trig;
                _fValWebSummary.ToolTip = "Website Accessed: " + rep.WebsiteVisitedSummary + "\nTrigger: " + (rep.WebTriggerSummary ?? "—");
                _fValAdId.Text = !string.IsNullOrEmpty(rep.AdIdSummary) ? rep.AdIdSummary : "—";
                _fValAdId.ToolTip = rep.AdIdSummary;
                _fValPageFrame.Text = !string.IsNullOrEmpty(rep.PageFrameSummary) ? rep.PageFrameSummary : "Top-Level Document Frame";
                _fValPageFrame.ToolTip = rep.PageFrameSummary;
            }
            else
            {
                _fValWebSummary.Text = "N/A (Non-browser or no correlated web history)";
                _fValWebSummary.ToolTip = null;
                _fValAdId.Text = "—";
                _fValAdId.ToolTip = null;
                _fValPageFrame.Text = "—";
                _fValPageFrame.ToolTip = null;
            }

            _fValServiceDesc.Text = rep.ServiceDescription ?? "—";
            _fValServiceDesc.ToolTip = rep.ServiceDescription;

            RebuildArtifactBreakdownBars(rep);
            BindCardGrid(_registryGrid, rep.RegistryEntries ?? new List<ForensicRegistryEntry>());
            BindCardGrid(_historyGrid, rep.ExecutionHistory ?? new List<ForensicHistoryEntry>());
            BindCardGrid(_browserUrlGrid, rep.BrowserUrlHistory ?? new List<ForensicBrowserUrlEntry>());

            RenderTopDownFlowGraph(rep);
            if (_refreshPopoutGraphCallback != null)
            {
                _refreshPopoutGraphCallback();
            }
        }

        // =========================================================================
        // FLOW GRAPH ENGINE: HIERARCHY, GLOWING "+" PORT RE-EXPAND & FORMATION DRAG
        // =========================================================================
        private void RenderPlaceholderGraph()
        {
            if (_camera == null) return;
            _camera.BackdropLayer.Children.Clear();
            _camera.EdgeLayer.Children.Clear();
            _camera.NodeLayer.Children.Clear();
            _liveNodeRects.Clear();
            _liveNodeBoxes.Clear();
            _liveNodeNormalBorders.Clear();
            _liveNodeNormalThickness.Clear();
            _liveNodeCallouts.Clear();
            _portPlusBadges.Clear();
            _nodeParentMap.Clear();
            _nodeChildrenMap.Clear();
            _graphNodeLookup.Clear();

            Border hintCard = new Border
            {
                Width = 620,
                Height = 96,
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(16, 14, 16, 14)
            };
            TextBlock hint = new TextBlock
            {
                Text = "Select an Observed Process above (or right-click any table row / Access Logging card -> Analyze Process)\nto render the interactive Traffic, Process Execution, Service, Registry, Browser & Endpoint Flow Graph.",
                Foreground = WidgetTheme.BrushTextSecondary,
                FontFamily = WidgetTheme.FontUi,
                FontSize = 12.4,
                TextAlignment = TextAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
            hintCard.Child = hint;
            Canvas.SetLeft(hintCard, 40);
            Canvas.SetTop(hintCard, 40);
            _camera.NodeLayer.Children.Add(hintCard);
            _liveNodeRects["__placeholder__"] = new Rect(40, 40, 620, 96);
            _camera.FitToBounds(false);
        }

        private void RebuildGraphHierarchyMaps(ProcessForensicReport rep)
        {
            _nodeParentMap.Clear();
            _nodeChildrenMap.Clear();
            _graphNodeLookup.Clear();
            if (rep == null || rep.GraphNodes == null) return;

            for (int i = 0; i < rep.GraphNodes.Count; i++)
            {
                ForensicGraphNode n = rep.GraphNodes[i];
                if (n != null && !string.IsNullOrEmpty(n.Id))
                {
                    _graphNodeLookup[n.Id] = n;
                }
            }

            if (rep.GraphEdges != null)
            {
                for (int i = 0; i < rep.GraphEdges.Count; i++)
                {
                    ForensicGraphEdge e = rep.GraphEdges[i];
                    if (e == null || string.IsNullOrEmpty(e.FromId) || string.IsNullOrEmpty(e.ToId)) continue;
                    if (string.Equals(e.FromId, e.ToId, StringComparison.OrdinalIgnoreCase)) continue;
                    if (!_graphNodeLookup.ContainsKey(e.FromId) || !_graphNodeLookup.ContainsKey(e.ToId)) continue;
                    if (_nodeParentMap.ContainsKey(e.ToId)) continue;
                    if (IsAncestorInParentMap(e.ToId, e.FromId)) continue;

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

        private bool IsAncestorInParentMap(string candidateAncestorId, string startNodeId)
        {
            int guard = 0;
            string cur = startNodeId;
            string parent;
            while (guard++ < 64 && _nodeParentMap.TryGetValue(cur, out parent) && !string.IsNullOrEmpty(parent))
            {
                if (string.Equals(parent, candidateAncestorId, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
                cur = parent;
            }
            return false;
        }

        public bool IsNodeHiddenByCollapse(string nodeId)
        {
            if (string.IsNullOrEmpty(nodeId)) return false;
            if (_collapsedNodeIds.Contains(nodeId)) return true;
            int guard = 0;
            string cur = nodeId;
            string parent;
            while (guard++ < 64 && _nodeParentMap.TryGetValue(cur, out parent) && !string.IsNullOrEmpty(parent))
            {
                if (_collapsedNodeIds.Contains(parent)) return true;
                cur = parent;
            }
            return false;
        }

        private int CountDescendantNodes(string nodeId)
        {
            List<string> kids;
            if (string.IsNullOrEmpty(nodeId) || !_nodeChildrenMap.TryGetValue(nodeId, out kids) || kids.Count == 0)
            {
                return 0;
            }
            int total = 0;
            for (int i = 0; i < kids.Count; i++)
            {
                total += 1 + CountDescendantNodes(kids[i]);
            }
            return total;
        }

        private void RemoveSubtreeFromCollapsedSet(string rootId)
        {
            if (string.IsNullOrEmpty(rootId)) return;
            _collapsedNodeIds.Remove(rootId);
            List<string> kids;
            if (_nodeChildrenMap.TryGetValue(rootId, out kids))
            {
                for (int i = 0; i < kids.Count; i++)
                {
                    RemoveSubtreeFromCollapsedSet(kids[i]);
                }
            }
        }

        public void CollapseGraphNodeLeg(string nodeId)
        {
            if (string.IsNullOrEmpty(nodeId) || !_graphNodeLookup.ContainsKey(nodeId)) return;
            CloseExpandedGraphNodePopup();

            string parentId;
            if (_nodeParentMap.TryGetValue(nodeId, out parentId) && !string.IsNullOrEmpty(parentId))
            {
                _collapsedNodeIds.Add(nodeId);
                _selectedNodeIds.Remove(nodeId);
                SyncCollapsedGraphVisibility();

                ForensicGraphNode selfNode = _graphNodeLookup[nodeId];
                ForensicGraphNode parentNode;
                _graphNodeLookup.TryGetValue(parentId, out parentNode);
                int subCount = CountDescendantNodes(nodeId);
                if (_setFooterNotice != null)
                {
                    _setFooterNotice(string.Format(
                        "Collapsed \"{0}\"{1} into \"{2}\" — Click glowing [+] on \"{2}\" (or Right-click) to expand.",
                        selfNode != null ? selfNode.Title : nodeId,
                        subCount > 0 ? string.Format(" (+{0} sub-card{1})", subCount, subCount == 1 ? "" : "s") : "",
                        parentNode != null ? parentNode.Title : parentId));
                }
                return;
            }

            List<string> kids;
            if (_nodeChildrenMap.TryGetValue(nodeId, out kids) && kids.Count > 0)
            {
                int collapsedNow = 0;
                for (int i = 0; i < kids.Count; i++)
                {
                    if (!_collapsedNodeIds.Contains(kids[i]))
                    {
                        _collapsedNodeIds.Add(kids[i]);
                        collapsedNow++;
                    }
                }
                if (collapsedNow == 0)
                {
                    for (int i = 0; i < kids.Count; i++)
                    {
                        RemoveSubtreeFromCollapsedSet(kids[i]);
                    }
                    SyncCollapsedGraphVisibility();
                    if (_setFooterNotice != null) _setFooterNotice("Expanded all child chains from root process card.");
                    return;
                }
                SyncCollapsedGraphVisibility();
                ForensicGraphNode rootNode = _graphNodeLookup[nodeId];
                if (_setFooterNotice != null)
                {
                    _setFooterNotice(string.Format(
                        "Collapsed downstream graph chains into \"{0}\" — Click glowing [+] to expand.",
                        rootNode != null ? rootNode.Title : nodeId));
                }
                return;
            }

            // Isolated 0-in / 0-out node: collapse into compact 30px pill in place
            if (_collapsedIsolatedIds.Contains(nodeId))
            {
                _collapsedIsolatedIds.Remove(nodeId);
            }
            else
            {
                _collapsedIsolatedIds.Add(nodeId);
            }
            if (_currentReport != null)
            {
                RenderTopDownFlowGraph(_currentReport);
            }
        }

        public void ExpandCollapsedGraphNodeLeg(string collapsedChildId, bool expandAllSubCards)
        {
            if (string.IsNullOrEmpty(collapsedChildId)) return;
            if (expandAllSubCards)
            {
                RemoveSubtreeFromCollapsedSet(collapsedChildId);
            }
            else
            {
                _collapsedNodeIds.Remove(collapsedChildId);
            }
            SyncCollapsedGraphVisibility();

            ForensicGraphNode childNode;
            if (_graphNodeLookup.TryGetValue(collapsedChildId, out childNode) && _setFooterNotice != null)
            {
                int subCount = CountDescendantNodes(collapsedChildId);
                _setFooterNotice(string.Format(
                    "Expanded \"{0}\"{1}.",
                    childNode.Title,
                    subCount > 0 ? string.Format(" and {0} associated sub-card{1}", subCount, subCount == 1 ? "" : "s") : ""));
            }
        }

        private void ExpandAllFoldedChildrenOfParent(string parentId)
        {
            List<string> kids;
            if (string.IsNullOrEmpty(parentId) || !_nodeChildrenMap.TryGetValue(parentId, out kids)) return;
            int count = 0;
            for (int i = 0; i < kids.Count; i++)
            {
                if (_collapsedNodeIds.Contains(kids[i]))
                {
                    RemoveSubtreeFromCollapsedSet(kids[i]);
                    count++;
                }
            }
            if (count > 0)
            {
                SyncCollapsedGraphVisibility();
                ForensicGraphNode pNode;
                _graphNodeLookup.TryGetValue(parentId, out pNode);
                if (_setFooterNotice != null)
                {
                    _setFooterNotice(string.Format(
                        "Expanded {0} tucked branch{1} from \"{2}\".",
                        count,
                        count == 1 ? "" : "es",
                        pNode != null ? pNode.Title : parentId));
                }
            }
        }

        public void ResizeGraphNodeCard(string nodeId, double width, double height)
        {
            if (string.IsNullOrEmpty(nodeId)) return;
            Border box;
            Rect curR;
            if (!_liveNodeBoxes.TryGetValue(nodeId, out box) || !_liveNodeRects.TryGetValue(nodeId, out curR))
                return;

            double nw = Math.Round(WidgetTheme.ClampSafe(width, 150.0, 960.0));
            double nh = Math.Round(WidgetTheme.ClampSafe(height, 38.0, 560.0));
            box.Width = nw;
            box.Height = nh;
            _liveNodeRects[nodeId] = new Rect(curR.Left, curR.Top, nw, nh);
            _customGraphNodeSizes[nodeId] = new Size(nw, nh);

            PositionAllPortPlusBadges();
            if (_currentReport != null)
            {
                RedrawGraphEdges(_currentReport);
            }
            if (_camera != null && _camera.AutoFit)
            {
                _camera.FitToBounds(false);
            }
        }

        private void SyncCollapsedGraphVisibility()
        {
            int visibleNodes = 0;
            int hiddenNodes = 0;
            foreach (KeyValuePair<string, Border> kv in _liveNodeBoxes)
            {
                bool hidden = IsNodeHiddenByCollapse(kv.Key);
                kv.Value.Visibility = hidden ? Visibility.Collapsed : Visibility.Visible;
                if (hidden) hiddenNodes++;
                else visibleNodes++;

                TextBlock callout;
                if (_liveNodeCallouts.TryGetValue(kv.Key, out callout))
                {
                    callout.Visibility = hidden ? Visibility.Collapsed : Visibility.Visible;
                }
            }

            // Update glowing gold "+" / "+N" connector port badges on visible parent cards
            foreach (KeyValuePair<string, PortPlusBadgeInfo> kv in _portPlusBadges)
            {
                string pid = kv.Key;
                PortPlusBadgeInfo info = kv.Value;
                if (IsNodeHiddenByCollapse(pid))
                {
                    info.Pill.Visibility = Visibility.Collapsed;
                    continue;
                }

                int foldedLegs = 0;
                int foldedTotalCards = 0;
                bool allSpineTargets = true;
                List<string> tuckedTitles = new List<string>();
                List<string> kids;
                if (_nodeChildrenMap.TryGetValue(pid, out kids))
                {
                    for (int i = 0; i < kids.Count; i++)
                    {
                        string kidId = kids[i];
                        if (_collapsedNodeIds.Contains(kidId))
                        {
                            foldedLegs++;
                            int subs = CountDescendantNodes(kidId);
                            foldedTotalCards += 1 + subs;
                            ForensicGraphNode kNode;
                            if (_graphNodeLookup.TryGetValue(kidId, out kNode) && kNode != null)
                            {
                                if (kNode.Tier > 1) allSpineTargets = false;
                                string tName = kNode.Title ?? kidId;
                                if (subs > 0) tName = tName + " (+" + subs + ")";
                                tuckedTitles.Add(tName);
                            }
                            else
                            {
                                allSpineTargets = false;
                                tuckedTitles.Add(kidId);
                            }
                        }
                    }
                }

                if (foldedTotalCards > 0)
                {
                    info.HorizontalPort = (_activeViewpoint == ViewTieredFlow) || allSpineTargets;
                    info.Label.Text = foldedTotalCards == 1 ? "+" : ("+" + foldedTotalCards);
                    info.Pill.ToolTip = string.Format(
                        "Tucked ({0} card{1}): {2}\nLeft-click [+] to expand all · Right-click to choose branch",
                        foldedTotalCards,
                        foldedTotalCards == 1 ? "" : "s",
                        string.Join(", ", tuckedTitles.ToArray()));
                    info.Pill.Visibility = Visibility.Visible;
                }
                else
                {
                    info.Pill.Visibility = Visibility.Collapsed;
                }
            }

            PositionAllPortPlusBadges();
            UpdateSelectionVisuals();

            if (_graphSubtitleBadge != null && _currentReport != null && _currentReport.GraphNodes != null)
            {
                if (hiddenNodes > 0)
                {
                    _graphSubtitleBadge.Text = string.Format(
                        "{0}/{1} nodes ({2} tucked) · Click glowing [+] port badge to expand",
                        visibleNodes, _currentReport.GraphNodes.Count, hiddenNodes);
                }
                else
                {
                    _graphSubtitleBadge.Text = string.Format(
                        "{0} nodes · Click to select/inspect · Ctrl+Click / Shift+Drag multi-select · [−] tucks into [+]",
                        _currentReport.GraphNodes.Count);
                }
            }

            if (_camera != null && _camera.AutoFit)
            {
                _camera.FitToBounds(false);
            }
            if (_refreshPopoutGraphCallback != null)
            {
                _refreshPopoutGraphCallback();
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

        private void RenderTopDownFlowGraph(ProcessForensicReport rep)
        {
            _camera.BackdropLayer.Children.Clear();
            _camera.EdgeLayer.Children.Clear();
            _camera.NodeLayer.Children.Clear();
            _liveNodeRects.Clear();
            _liveNodeBoxes.Clear();
            _liveNodeNormalBorders.Clear();
            _liveNodeNormalThickness.Clear();
            _liveNodeCallouts.Clear();
            _portPlusBadges.Clear();

            string viewShort = _activeViewpoint == ViewWaterfall ? "WATERFALL"
                : (_activeViewpoint == ViewHostCoreOrbit ? "ORBIT" : "TIERED");
            if (_mapHeaderTitle != null)
            {
                _mapHeaderTitle.Text = (rep != null && !string.IsNullOrEmpty(rep.ProcessName))
                    ? string.Format("FLOW · {0} ({1})", viewShort, rep.ProcessName)
                    : ("FLOW · " + viewShort);
            }

            if (rep == null || rep.GraphNodes == null || rep.GraphNodes.Count == 0)
            {
                RenderPlaceholderGraph();
                return;
            }

            RebuildGraphHierarchyMaps(rep);

            for (int i = 0; i < rep.GraphNodes.Count; i++)
            {
                ForensicGraphNode n = rep.GraphNodes[i];
                if (n == null || string.IsNullOrEmpty(n.Id)) continue;
                Size sz;
                if (_collapsedIsolatedIds.Contains(n.Id))
                {
                    sz = new Size(210.0, 30.0);
                }
                else if (!_customGraphNodeSizes.TryGetValue(n.Id, out sz))
                {
                    sz = MeasureNodeBox(n);
                }
                Rect initRect = new Rect(0, 0, sz.Width, sz.Height);
                _liveNodeRects[n.Id] = initRect;
                DrawRichGraphNode(n, initRect);
            }

            ApplyGraphNodeLayout(rep);
            SyncCollapsedGraphVisibility();

            _camera.FitToBounds(false);
            Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(delegate
            {
                if (_camera != null && _camera.AutoFit)
                {
                    _camera.FitToBounds(false);
                }
            }));
        }

        private readonly List<Tuple<double, double, double, string>> _lastStageBanners = new List<Tuple<double, double, double, string>>();

        private void ApplyGraphNodeLayout(ProcessForensicReport rep)
        {
            _lastStageBanners.Clear();
            if (rep == null || rep.GraphNodes == null || rep.GraphNodes.Count == 0) return;

            if (_activeViewpoint == ViewTieredFlow)
            {
                ApplyTieredFlowForensicLayout(rep);
            }
            else if (_activeViewpoint == ViewHostCoreOrbit)
            {
                ApplyHostCoreOrbitForensicLayout(rep);
            }
            else
            {
                ApplyWaterfallForensicLayout(rep);
            }

            RenderActiveViewpointBackdropsOn(_camera.BackdropLayer, rep);

            // Overlay any user-dragged custom card coordinates saved specifically for this viewpoint
            string prefix = _activeViewpoint + "|";
            foreach (KeyValuePair<string, Point> kv in _customGraphNodePositions)
            {
                if (!kv.Key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) continue;
                string nodeId = kv.Key.Substring(prefix.Length);
                Rect curR;
                if (!IsNodeHiddenByCollapse(nodeId) && _liveNodeRects.TryGetValue(nodeId, out curR))
                {
                    SetGraphNodePosition(nodeId, new Rect(kv.Value.X, kv.Value.Y, curR.Width, curR.Height));
                }
            }
        }

        private void RenderActiveViewpointBackdropsOn(Canvas layer, ProcessForensicReport rep)
        {
            if (layer == null) return;
            layer.Children.Clear();
            if (_activeViewpoint == ViewHostCoreOrbit)
            {
                Point center = new Point(760.0, 520.0);
                DrawOrbitGuideRingOn(layer, center, 255.0, "HOST & LINEAGE RING");
                DrawOrbitGuideRingOn(layer, center, 435.0, "WEB & FRAME TRIGGERS RING");
                DrawOrbitGuideRingOn(layer, center, 615.0, "NETWORK PERIMETER RING");
            }
            else
            {
                for (int i = 0; i < _lastStageBanners.Count; i++)
                {
                    Tuple<double, double, double, string> b = _lastStageBanners[i];
                    DrawBackdropBannerOn(layer, b.Item1, b.Item2, b.Item3, b.Item4);
                }
            }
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
                Stroke = FrozenAlphaBrush(90, 225, 29, 72),
                StrokeThickness = 1.2,
                StrokeDashArray = new DoubleCollection(new double[] { 5.0, 4.0 })
            };
            Canvas.SetLeft(ring, center.X - rx);
            Canvas.SetTop(ring, center.Y - ry);
            layer.Children.Add(ring);

            TextBlock lbl = WidgetTheme.MakeSingleLineText(ringTitle, 9.0, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
            Canvas.SetLeft(lbl, center.X - 64.0);
            Canvas.SetTop(lbl, center.Y - ry - 14.0);
            layer.Children.Add(lbl);
        }

        private void ApplyTieredFlowForensicLayout(ProcessForensicReport rep)
        {
            List<ForensicGraphNode>[] rawBuckets = new List<ForensicGraphNode>[5];
            for (int b = 0; b < 5; b++) rawBuckets[b] = new List<ForensicGraphNode>();

            for (int i = 0; i < rep.GraphNodes.Count; i++)
            {
                ForensicGraphNode n = rep.GraphNodes[i];
                if (n == null || string.IsNullOrEmpty(n.Id) || IsNodeHiddenByCollapse(n.Id)) continue;
                int slot = n.Tier < 0 ? 0 : (n.Tier > 4 ? 4 : n.Tier);
                if (n.Kind == "NetBlocked" || n.Kind == "NetAllowed") slot = 4;
                else if (n.Kind == "AdFrame") slot = 3;
                else if (n.Kind == "Target") slot = 1;
                else if (n.Kind == "Ancestor") slot = 0;
                rawBuckets[slot].Add(n);
            }

            string[] baseLabels = new string[]
            {
                "PARENT LINEAGE (PPID)",
                "INVESTIGATED PROCESS",
                "HOST, WEB & CHILD ARTIFACTS",
                "AD / IFRAME TRIGGERS",
                "NETWORK DESTINATIONS"
            };

            List<List<ForensicGraphNode>> activeCols = new List<List<ForensicGraphNode>>();
            List<string> activeHeaders = new List<string>();
            for (int b = 0; b < 5; b++)
            {
                if (rawBuckets[b].Count == 0) continue;
                activeCols.Add(rawBuckets[b]);
                activeHeaders.Add(string.Format("TIER {0} · {1}", activeCols.Count, baseLabels[b]));
            }

            if (activeCols.Count == 0) return;

            double hGutter = 92.0;
            double vGap = 26.0;
            double[] colWidths = new double[activeCols.Count];
            double[] colHeights = new double[activeCols.Count];
            double maxColH = 180.0;

            for (int c = 0; c < activeCols.Count; c++)
            {
                double maxW = 240.0;
                double sumH = 0.0;
                List<ForensicGraphNode> col = activeCols[c];
                for (int i = 0; i < col.Count; i++)
                {
                    Rect r = _liveNodeRects[col[i].Id];
                    if (r.Width > maxW) maxW = r.Width;
                    sumH += r.Height + (i > 0 ? vGap : 0.0);
                }
                colWidths[c] = maxW;
                colHeights[c] = sumH;
                if (sumH > maxColH) maxColH = sumH;
            }

            double curX = 24.0;
            double startBaseY = 54.0;
            for (int c = 0; c < activeCols.Count; c++)
            {
                double colW = colWidths[c];
                _lastStageBanners.Add(Tuple.Create(curX, 8.0, colW, activeHeaders[c]));

                double curY = startBaseY + Math.Max(0.0, (maxColH - colHeights[c]) * 0.5);
                List<ForensicGraphNode> col = activeCols[c];
                for (int i = 0; i < col.Count; i++)
                {
                    ForensicGraphNode n = col[i];
                    Rect r = _liveNodeRects[n.Id];
                    double nx = Math.Round(curX + ((colW - r.Width) * 0.5));
                    SetGraphNodePosition(n.Id, new Rect(nx, Math.Round(curY), r.Width, r.Height));
                    curY += r.Height + vGap;
                }
                curX += colW + hGutter;
            }
        }

        private void ApplyHostCoreOrbitForensicLayout(ProcessForensicReport rep)
        {
            Point center = new Point(760.0, 520.0);
            double rInner = 255.0;
            double rMiddle = 435.0;
            double rOuter = 615.0;

            List<ForensicGraphNode> coreNodes = new List<ForensicGraphNode>();
            List<ForensicGraphNode> innerRing = new List<ForensicGraphNode>();
            List<ForensicGraphNode> midRing = new List<ForensicGraphNode>();
            List<ForensicGraphNode> outerRing = new List<ForensicGraphNode>();

            for (int i = 0; i < rep.GraphNodes.Count; i++)
            {
                ForensicGraphNode n = rep.GraphNodes[i];
                if (n == null || string.IsNullOrEmpty(n.Id) || IsNodeHiddenByCollapse(n.Id)) continue;
                if (n.Kind == "Target" || n.Tier == 1) coreNodes.Add(n);
                else if (n.Kind == "NetBlocked" || n.Kind == "NetAllowed" || n.Tier >= 4) outerRing.Add(n);
                else if (n.Kind == "Website" || n.Kind == "AdFrame" || n.Tier == 3) midRing.Add(n);
                else innerRing.Add(n);
            }

            if (coreNodes.Count == 1)
            {
                Rect r = _liveNodeRects[coreNodes[0].Id];
                SetGraphNodePosition(coreNodes[0].Id, new Rect(Math.Round(center.X - (r.Width * 0.5)), Math.Round(center.Y - (r.Height * 0.5)), r.Width, r.Height));
            }
            else if (coreNodes.Count > 1)
            {
                PlaceForensicNodesOnRing(coreNodes, center, 110.0, -Math.PI * 0.5, null);
            }

            PlaceForensicNodesOnRing(innerRing, center, rInner, -Math.PI * 0.5, null);

            Dictionary<string, double> midAngles = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
            PlaceForensicNodesOnRing(midRing, center, rMiddle, 0.18, midAngles);

            // Sort outer network destinations radially by their triggering Website / AdFrame angle
            Dictionary<string, double> desiredOuterAngle = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < outerRing.Count; i++)
            {
                ForensicGraphNode oNode = outerRing[i];
                double ang = -Math.PI * 0.5;
                if (rep.GraphEdges != null)
                {
                    for (int e = 0; e < rep.GraphEdges.Count; e++)
                    {
                        ForensicGraphEdge edge = rep.GraphEdges[e];
                        if (edge != null && string.Equals(edge.ToId, oNode.Id, StringComparison.OrdinalIgnoreCase))
                        {
                            double ma;
                            if (midAngles.TryGetValue(edge.FromId, out ma))
                            {
                                ang = ma;
                                break;
                            }
                        }
                    }
                }
                desiredOuterAngle[oNode.Id] = ang;
            }

            outerRing.Sort(delegate(ForensicGraphNode a, ForensicGraphNode b)
            {
                int cmp = desiredOuterAngle[a.Id].CompareTo(desiredOuterAngle[b.Id]);
                return cmp != 0 ? cmp : string.Compare(a.Id, b.Id, StringComparison.Ordinal);
            });

            PlaceForensicNodesOnRing(outerRing, center, rOuter, 0.18, null);

            // 16-Iteration Bounding-Box Overlap Relaxation Pass
            List<string> allIds = new List<string>();
            for (int i = 0; i < coreNodes.Count; i++) allIds.Add(coreNodes[i].Id);
            for (int i = 0; i < innerRing.Count; i++) allIds.Add(innerRing[i].Id);
            for (int i = 0; i < midRing.Count; i++) allIds.Add(midRing[i].Id);
            for (int i = 0; i < outerRing.Count; i++) allIds.Add(outerRing[i].Id);

            const double pad = 14.0;
            for (int iter = 0; iter < 16; iter++)
            {
                bool movedAny = false;
                for (int i = 0; i < allIds.Count; i++)
                {
                    for (int j = i + 1; j < allIds.Count; j++)
                    {
                        string idA = allIds[i];
                        string idB = allIds[j];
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
                                SetGraphNodePosition(idA, new Rect(Math.Round(a.Left + push), a.Top, a.Width, a.Height));
                                SetGraphNodePosition(idB, new Rect(Math.Round(b.Left - push), b.Top, b.Width, b.Height));
                            }
                            else
                            {
                                double push = (overlapY * 0.52) * (ay <= by ? -1.0 : 1.0);
                                SetGraphNodePosition(idA, new Rect(a.Left, Math.Round(a.Top + push), a.Width, a.Height));
                                SetGraphNodePosition(idB, new Rect(b.Left, Math.Round(b.Top - push), b.Width, b.Height));
                            }
                        }
                    }
                }
                if (!movedAny) break;
            }
        }

        private void PlaceForensicNodesOnRing(
            List<ForensicGraphNode> nodes,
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
                if (outAngles != null) outAngles[nodes[i].Id] = ang;
                Rect r = _liveNodeRects[nodes[i].Id];
                double cx = center.X + (Math.Cos(ang) * radius);
                double cy = center.Y + (Math.Sin(ang) * radius * 0.78);
                SetGraphNodePosition(nodes[i].Id, new Rect(Math.Round(cx - (r.Width * 0.5)), Math.Round(cy - (r.Height * 0.5)), r.Width, r.Height));
            }
        }

        private void ApplyWaterfallForensicLayout(ProcessForensicReport rep)
        {
            double colGap = 18.0;
            double topRowGap = 96.0;
            double vGap = 36.0;
            double sideMargin = 20.0;

            Dictionary<string, ForensicGraphNode> nodeById = new Dictionary<string, ForensicGraphNode>(StringComparer.OrdinalIgnoreCase);
            List<ForensicGraphNode> topSpine = new List<ForensicGraphNode>();
            List<ForensicGraphNode> lowerNodes = new List<ForensicGraphNode>();

            for (int i = 0; i < rep.GraphNodes.Count; i++)
            {
                ForensicGraphNode n = rep.GraphNodes[i];
                if (n == null || string.IsNullOrEmpty(n.Id)) continue;
                if (IsNodeHiddenByCollapse(n.Id)) continue;
                nodeById[n.Id] = n;
                if (n.Tier <= 1) topSpine.Add(n);
                else lowerNodes.Add(n);
            }

            Dictionary<string, string> primaryParent = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, List<ForensicGraphNode>> treeChildren = new Dictionary<string, List<ForensicGraphNode>>(StringComparer.OrdinalIgnoreCase);

            if (rep.GraphEdges != null)
            {
                for (int i = 0; i < rep.GraphEdges.Count; i++)
                {
                    ForensicGraphEdge e = rep.GraphEdges[i];
                    if (e == null || string.IsNullOrEmpty(e.FromId) || string.IsNullOrEmpty(e.ToId)) continue;
                    ForensicGraphNode childN, parentN;
                    if (!nodeById.TryGetValue(e.ToId, out childN) || !nodeById.TryGetValue(e.FromId, out parentN)) continue;
                    if (childN.Tier <= 1) continue;
                    if (primaryParent.ContainsKey(childN.Id)) continue;

                    primaryParent[childN.Id] = parentN.Id;
                    if (parentN.Tier >= 2)
                    {
                        List<ForensicGraphNode> kids;
                        if (!treeChildren.TryGetValue(parentN.Id, out kids))
                        {
                            kids = new List<ForensicGraphNode>();
                            treeChildren[parentN.Id] = kids;
                        }
                        kids.Add(childN);
                    }
                }
            }

            List<ForensicGraphNode> branchRoots = new List<ForensicGraphNode>();
            for (int i = 0; i < lowerNodes.Count; i++)
            {
                ForensicGraphNode n = lowerNodes[i];
                string pid;
                if (!primaryParent.TryGetValue(n.Id, out pid))
                {
                    branchRoots.Add(n);
                }
                else
                {
                    ForensicGraphNode pNode;
                    if (!nodeById.TryGetValue(pid, out pNode) || pNode.Tier <= 1)
                    {
                        branchRoots.Add(n);
                    }
                }
            }

            branchRoots.Sort(delegate(ForensicGraphNode a, ForensicGraphNode b)
            {
                int oa = GetBranchSortBucket(a, treeChildren);
                int ob = GetBranchSortBucket(b, treeChildren);
                if (oa != ob) return oa.CompareTo(ob);
                return string.Compare(a.Id, b.Id, StringComparison.Ordinal);
            });

            Dictionary<string, double> subtreeWidths = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
            double totalBranchesW = 0.0;
            for (int i = 0; i < branchRoots.Count; i++)
            {
                double sw = ComputeSubtreeColumnWidth(branchRoots[i], treeChildren, colGap, subtreeWidths);
                totalBranchesW += sw + (i > 0 ? colGap : 0.0);
            }

            double topSpineW = 0.0;
            double topSpineMaxH = 0.0;
            for (int i = 0; i < topSpine.Count; i++)
            {
                Rect r = _liveNodeRects[topSpine[i].Id];
                topSpineW += r.Width + (i > 0 ? topRowGap : 0.0);
                if (r.Height > topSpineMaxH) topSpineMaxH = r.Height;
            }

            double layoutWidth = Math.Max(560.0, Math.Max(topSpineW, totalBranchesW) + (sideMargin * 2.0));
            _lastStageBanners.Add(Tuple.Create(Math.Round((layoutWidth - 540.0) * 0.5), 6.0, 540.0, "▼ WATERFALL · PARENT LINEAGE -> PROCESS -> ARTIFACTS & ENDPOINTS"));

            double curY = 44.0;
            if (topSpine.Count > 0)
            {
                double sx = Math.Round((layoutWidth - topSpineW) * 0.5);
                for (int i = 0; i < topSpine.Count; i++)
                {
                    ForensicGraphNode n = topSpine[i];
                    Rect oldR = _liveNodeRects[n.Id];
                    double offY = (topSpineMaxH - oldR.Height) * 0.5;
                    SetGraphNodePosition(n.Id, new Rect(sx, Math.Round(curY + offY), oldR.Width, oldR.Height));
                    sx += oldR.Width + topRowGap;
                }
                curY += topSpineMaxH + vGap;
            }

            if (branchRoots.Count > 0)
            {
                double colX = Math.Round((layoutWidth - totalBranchesW) * 0.5);
                for (int i = 0; i < branchRoots.Count; i++)
                {
                    ForensicGraphNode root = branchRoots[i];
                    double subW = subtreeWidths[root.Id];
                    PlaceSubtreeColumnRecursive(root, colX, curY, vGap, colGap, treeChildren, subtreeWidths);
                    colX += subW + colGap;
                }
            }
        }

        private static int GetBranchSortBucket(
            ForensicGraphNode root,
            Dictionary<string, List<ForensicGraphNode>> treeChildren)
        {
            if (root == null) return 9;
            if (root.Kind == "Registry") return 0;
            if (SubtreeContainsBlockedOrAd(root, treeChildren)) return 1;
            if (root.Kind == "Website") return 2;
            if (root.Kind == "NetBlocked" || root.Kind == "NetAllowed") return 3;
            if (root.Kind == "Child") return 4;
            return 5;
        }

        private static bool SubtreeContainsBlockedOrAd(
            ForensicGraphNode u,
            Dictionary<string, List<ForensicGraphNode>> treeChildren)
        {
            if (u == null) return false;
            if (u.Kind == "NetBlocked" || u.Kind == "AdFrame") return true;
            List<ForensicGraphNode> kids;
            if (treeChildren.TryGetValue(u.Id, out kids))
            {
                for (int i = 0; i < kids.Count; i++)
                {
                    if (SubtreeContainsBlockedOrAd(kids[i], treeChildren)) return true;
                }
            }
            return false;
        }

        private double ComputeSubtreeColumnWidth(
            ForensicGraphNode u,
            Dictionary<string, List<ForensicGraphNode>> treeChildren,
            double colGap,
            Dictionary<string, double> memo)
        {
            double selfW = _liveNodeRects[u.Id].Width;
            List<ForensicGraphNode> kids;
            if (!treeChildren.TryGetValue(u.Id, out kids) || kids.Count == 0)
            {
                memo[u.Id] = selfW;
                return selfW;
            }

            double kidsTotal = 0.0;
            for (int i = 0; i < kids.Count; i++)
            {
                kidsTotal += ComputeSubtreeColumnWidth(kids[i], treeChildren, colGap, memo) + (i > 0 ? colGap : 0.0);
            }
            double res = Math.Max(selfW, kidsTotal);
            memo[u.Id] = res;
            return res;
        }

        private double PlaceSubtreeColumnRecursive(
            ForensicGraphNode u,
            double colLeft,
            double curY,
            double vGap,
            double colGap,
            Dictionary<string, List<ForensicGraphNode>> treeChildren,
            Dictionary<string, double> subtreeWidths)
        {
            Rect oldR = _liveNodeRects[u.Id];
            double subW = subtreeWidths[u.Id];
            double ux = Math.Round(colLeft + ((subW - oldR.Width) * 0.5));
            SetGraphNodePosition(u.Id, new Rect(ux, Math.Round(curY), oldR.Width, oldR.Height));

            double maxBottom = curY + oldR.Height;
            List<ForensicGraphNode> kids;
            if (treeChildren.TryGetValue(u.Id, out kids) && kids.Count > 0)
            {
                double kidsTotal = 0.0;
                for (int i = 0; i < kids.Count; i++)
                {
                    kidsTotal += subtreeWidths[kids[i].Id] + (i > 0 ? colGap : 0.0);
                }
                double childX = colLeft + ((subW - kidsTotal) * 0.5);
                double childY = curY + oldR.Height + vGap;
                for (int i = 0; i < kids.Count; i++)
                {
                    double kw = subtreeWidths[kids[i].Id];
                    double b = PlaceSubtreeColumnRecursive(kids[i], childX, childY, vGap, colGap, treeChildren, subtreeWidths);
                    if (b > maxBottom) maxBottom = b;
                    childX += kw + colGap;
                }
            }
            return maxBottom;
        }

        private void SetGraphNodePosition(string nodeId, Rect r)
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

        private void RedrawGraphEdges(ProcessForensicReport rep)
        {
            if (_camera == null) return;
            HashSet<string> focusSet = (_isolateSelectedSubgraph && _selectedNodeIds.Count > 0)
                ? BuildIsolatedConnectedNodeSet()
                : null;
            DrawEdgesOnCanvas(_camera.EdgeLayer, rep, _liveNodeRects, focusSet);
        }

        private void DrawEdgesOnCanvas(
            Canvas edgeLayer,
            ProcessForensicReport rep,
            Dictionary<string, Rect> nodeRects,
            HashSet<string> isolateFocusSet)
        {
            edgeLayer.Children.Clear();
            if (rep == null || rep.GraphEdges == null) return;

            SolidColorBrush spineBrush = FrozenBrush(244, 63, 94);
            SolidColorBrush webBrush = FrozenBrush(16, 185, 129);
            SolidColorBrush adFrameBrush = FrozenBrush(234, 179, 8);
            SolidColorBrush regBrush = FrozenBrush(167, 139, 250);
            SolidColorBrush childBrush = FrozenBrush(249, 115, 22);
            SolidColorBrush netBrush = FrozenBrush(56, 189, 248);
            SolidColorBrush blkBrush = FrozenBrush(244, 63, 94);

            for (int i = 0; i < rep.GraphEdges.Count; i++)
            {
                ForensicGraphEdge edge = rep.GraphEdges[i];
                if (edge == null || IsNodeHiddenByCollapse(edge.FromId) || IsNodeHiddenByCollapse(edge.ToId))
                    continue;
                Rect fromR, toR;
                if (!nodeRects.TryGetValue(edge.FromId, out fromR) || !nodeRects.TryGetValue(edge.ToId, out toR))
                    continue;

                double edgeOpacity = (isolateFocusSet == null || (isolateFocusSet.Contains(edge.FromId) && isolateFocusSet.Contains(edge.ToId)))
                    ? 1.0
                    : 0.18;

                Brush stroke = netBrush;
                if (edge.IsBlocked) stroke = blkBrush;
                else if (edge.IsSpine) stroke = spineBrush;
                else if (edge.Label != null && edge.Label.IndexOf("AdIframe", StringComparison.OrdinalIgnoreCase) >= 0) stroke = adFrameBrush;
                else if (edge.Label != null && edge.Label.IndexOf("Website", StringComparison.OrdinalIgnoreCase) >= 0) stroke = webBrush;
                else if (edge.Label != null && edge.Label.IndexOf("Registry", StringComparison.OrdinalIgnoreCase) >= 0) stroke = regBrush;
                else if (edge.Label != null && edge.Label.IndexOf("Binary", StringComparison.OrdinalIgnoreCase) >= 0) stroke = childBrush;

                Point fromCenter = new Point(fromR.Left + (fromR.Width * 0.5), fromR.Top + (fromR.Height * 0.5));
                Point toCenter = new Point(toR.Left + (toR.Width * 0.5), toR.Top + (toR.Height * 0.5));

                bool useHorizontalBezier =
                    (_activeViewpoint == ViewTieredFlow && Math.Abs(toCenter.X - fromCenter.X) > (fromR.Width * 0.45)) ||
                    (_activeViewpoint == ViewHostCoreOrbit && Math.Abs(toCenter.X - fromCenter.X) > Math.Abs(toCenter.Y - fromCenter.Y) * 1.15);

                if (useHorizontalBezier)
                {
                    bool goRight = toCenter.X >= fromCenter.X;
                    Point hStart = new Point(goRight ? fromR.Right : fromR.Left, fromCenter.Y);
                    Point hEnd = new Point(goRight ? toR.Left : toR.Right, toCenter.Y);
                    double ctrlH = Math.Max(34.0, Math.Abs(hEnd.X - hStart.X) * 0.44);
                    Point hc1 = new Point(hStart.X + (goRight ? ctrlH : -ctrlH), hStart.Y);
                    Point hc2 = new Point(hEnd.X + (goRight ? -ctrlH : ctrlH), hEnd.Y);

                    PathFigure hFig = new PathFigure { StartPoint = hStart, IsClosed = false };
                    hFig.Segments.Add(new BezierSegment(hc1, hc2, hEnd, true));
                    PathGeometry hGeom = new PathGeometry();
                    hGeom.Figures.Add(hFig);

                    System.Windows.Shapes.Path hCurve = new System.Windows.Shapes.Path
                    {
                        Data = hGeom,
                        Stroke = stroke,
                        StrokeThickness = edge.IsSpine || edge.IsBlocked ? 2.2 : 1.85,
                        Opacity = edgeOpacity
                    };
                    if (edge.IsDashed)
                    {
                        hCurve.StrokeDashArray = new DoubleCollection(new double[] { 4.5, 3.0 });
                    }
                    edgeLayer.Children.Add(hCurve);

                    Vector hTip = hEnd - hc2;
                    if (hTip.Length < 0.5) hTip = hEnd - hStart;
                    DrawArrowheadOn(edgeLayer, hEnd, hTip, stroke, edgeOpacity);

                    if (!string.IsNullOrEmpty(edge.Label))
                    {
                        Point hMid = EvalCubicBezier(hStart, hc1, hc2, hEnd, 0.50);
                        DrawEdgePillLabelOn(edgeLayer, hMid, edge.Label, stroke, edgeOpacity);
                    }
                    continue;
                }

                if (Math.Abs(fromCenter.Y - toCenter.Y) < 42 && Math.Abs(toCenter.X - fromCenter.X) > (fromR.Width * 0.5))
                {
                    bool goRight = toCenter.X >= fromCenter.X;
                    Point hStart = new Point(goRight ? fromR.Right : fromR.Left, fromCenter.Y);
                    Point hEnd = new Point(goRight ? toR.Left : toR.Right, toCenter.Y);
                    Line hLine = new Line
                    {
                        X1 = hStart.X,
                        Y1 = hStart.Y,
                        X2 = hEnd.X + (goRight ? -4 : 4),
                        Y2 = hEnd.Y,
                        Stroke = stroke,
                        StrokeThickness = 2.2,
                        Opacity = edgeOpacity
                    };
                    edgeLayer.Children.Add(hLine);
                    DrawArrowheadOn(edgeLayer, hEnd, new Vector(goRight ? 1 : -1, 0), stroke, edgeOpacity);
                    if (!string.IsNullOrEmpty(edge.Label))
                    {
                        DrawEdgePillLabelOn(edgeLayer, new Point((hStart.X + hEnd.X) * 0.5, ((hStart.Y + hEnd.Y) * 0.5) - 13), edge.Label, stroke, edgeOpacity);
                    }
                    continue;
                }

                bool downward = toCenter.Y >= fromCenter.Y;
                Point startPt = new Point(fromCenter.X, downward ? fromR.Bottom : fromR.Top);
                Point endPt = new Point(toCenter.X, downward ? toR.Top : toR.Bottom);

                double dx = endPt.X - startPt.X;
                if (Math.Abs(dx) > 55)
                {
                    double shift = WidgetTheme.ClampSafe(dx * 0.18, -(fromR.Width * 0.34), fromR.Width * 0.34);
                    startPt.X += shift;
                }

                double dy = endPt.Y - startPt.Y;
                double ctrlSpan = Math.Max(26.0, Math.Abs(dy) * 0.48);
                Point c1 = new Point(startPt.X, startPt.Y + (downward ? ctrlSpan : -ctrlSpan));
                Point c2 = new Point(endPt.X, endPt.Y + (downward ? -ctrlSpan : ctrlSpan));

                PathFigure fig = new PathFigure { StartPoint = startPt, IsClosed = false };
                fig.Segments.Add(new BezierSegment(c1, c2, new Point(endPt.X, endPt.Y + (downward ? -3 : 3)), true));
                PathGeometry geom = new PathGeometry();
                geom.Figures.Add(fig);

                System.Windows.Shapes.Path curve = new System.Windows.Shapes.Path
                {
                    Data = geom,
                    Stroke = stroke,
                    StrokeThickness = edge.IsSpine || edge.IsBlocked ? 2.2 : 1.85,
                    Opacity = edgeOpacity
                };
                if (edge.IsDashed)
                {
                    curve.StrokeDashArray = new DoubleCollection(new double[] { 4.5, 3.0 });
                }
                edgeLayer.Children.Add(curve);

                Vector tipDir = endPt - c2;
                if (tipDir.Length < 0.5) tipDir = new Vector(0, downward ? 1 : -1);
                DrawArrowheadOn(edgeLayer, endPt, tipDir, stroke, edgeOpacity);

                if (!string.IsNullOrEmpty(edge.Label))
                {
                    Point mid = EvalCubicBezier(startPt, c1, c2, endPt, 0.50);
                    DrawEdgePillLabelOn(edgeLayer, mid, edge.Label, stroke, edgeOpacity);
                }
            }
        }

        private static Size MeasureNodeBox(ForensicGraphNode n)
        {
            int titleChars = (n.Title != null ? n.Title.Length : 8) + 4;
            int maxChars = Math.Max(titleChars, n.Subtitle != null ? n.Subtitle.Length : 0);
            if (!string.IsNullOrEmpty(n.DetailLine1) && n.DetailLine1.Length > maxChars) maxChars = n.DetailLine1.Length;
            if (!string.IsNullOrEmpty(n.DetailLine2) && n.DetailLine2.Length > maxChars) maxChars = n.DetailLine2.Length;

            bool isHero = (n.Kind == "Target");
            double w = (maxChars * 6.8) + 30.0;
            w = WidgetTheme.ClampSafe(w, isHero ? 260 : 215, isHero ? 440 : 375);

            int lines = 1;
            if (!string.IsNullOrEmpty(n.Callout)) lines++;
            if (!string.IsNullOrEmpty(n.Subtitle)) lines++;
            if (!string.IsNullOrEmpty(n.DetailLine1)) lines++;
            if (!string.IsNullOrEmpty(n.DetailLine2)) lines++;

            double h = 14.0 + (lines * 14.2);
            return new Size(Math.Round(w), Math.Round(Math.Max(52, h)));
        }

        private static void ResolveForensicNodePalette(
            ForensicGraphNode node,
            out Brush bg,
            out Brush border,
            out Brush titleFg,
            out Brush subFg,
            out Brush calloutFg,
            out CornerRadius radius)
        {
            // Sleek SecurePC v2.4.3 dark-slate obsidian glass cards with crisp 1.4px vector accents
            titleFg = FrozenBrush(244, 248, 252);
            radius = new CornerRadius(7);

            if (node.Kind == "Target")
            {
                bg = FrozenBrush(36, 14, 24);
                border = FrozenBrush(244, 63, 94);
                subFg = FrozenBrush(226, 182, 194);
                calloutFg = FrozenBrush(251, 113, 133);
            }
            else if (node.Kind == "Ancestor")
            {
                bg = FrozenBrush(28, 21, 14);
                border = FrozenBrush(245, 158, 11);
                subFg = FrozenBrush(214, 192, 156);
                calloutFg = FrozenBrush(251, 191, 36);
            }
            else if (node.Kind == "Website")
            {
                bg = FrozenBrush(12, 29, 25);
                border = WidgetTheme.BrushEmerald;
                subFg = FrozenBrush(164, 214, 192);
                calloutFg = WidgetTheme.BrushEmerald;
            }
            else if (node.Kind == "AdFrame")
            {
                bg = FrozenBrush(29, 24, 13);
                border = FrozenBrush(250, 204, 21);
                subFg = FrozenBrush(224, 208, 148);
                calloutFg = FrozenBrush(250, 204, 21);
            }
            else if (node.Kind == "Registry")
            {
                bg = FrozenBrush(21, 17, 38);
                border = FrozenBrush(167, 139, 250);
                subFg = FrozenBrush(196, 186, 232);
                calloutFg = FrozenBrush(167, 139, 250);
            }
            else if (node.Kind == "Child")
            {
                bg = FrozenBrush(30, 19, 14);
                border = FrozenBrush(249, 115, 22);
                subFg = FrozenBrush(226, 188, 162);
                calloutFg = WidgetTheme.BrushGentleOrange;
            }
            else if (node.Kind == "NetBlocked")
            {
                bg = FrozenBrush(34, 12, 22);
                border = WidgetTheme.BrushCrimson;
                subFg = FrozenBrush(234, 168, 182);
                calloutFg = WidgetTheme.BrushCrimsonBright;
            }
            else
            {
                bg = FrozenBrush(13, 24, 38);
                border = WidgetTheme.BrushCyan;
                subFg = FrozenBrush(168, 206, 230);
                calloutFg = WidgetTheme.BrushCyan;
            }
        }

        private void DrawRichGraphNode(ForensicGraphNode node, Rect rect)
        {
            Brush bg, border, titleFg, subFg, calloutFg;
            CornerRadius radius;
            ResolveForensicNodePalette(node, out bg, out border, out titleFg, out subFg, out calloutFg, out radius);
            Brush detailFg = FrozenBrush(226, 232, 240);
            double normalThick = node.Kind == "Target" ? 2.0 : 1.4;

            _liveNodeNormalBorders[node.Id] = border;
            _liveNodeNormalThickness[node.Id] = normalThick;

            // Compact Isolated Collapsed Pill rendering
            if (_collapsedIsolatedIds.Contains(node.Id))
            {
                Border pillBox = new Border
                {
                    Width = rect.Width,
                    Height = 30.0,
                    Background = BrushGoldPortFill,
                    BorderBrush = BrushGoldSelect,
                    BorderThickness = new Thickness(1.6),
                    CornerRadius = new CornerRadius(15),
                    Padding = new Thickness(10, 3, 10, 3),
                    Cursor = Cursors.Hand,
                    ToolTip = "Isolated collapsed probe: " + (node.Title ?? node.Id) + " — Click [+] to expand"
                };
                string capturedIsoId = node.Id;
                StackPanel isoRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
                isoRow.Children.Add(WidgetTheme.MakeSingleLineText("+  ", 12.0, FontWeights.Bold, BrushGoldSelect, WidgetTheme.FontMono));
                isoRow.Children.Add(WidgetTheme.MakeSingleLineText(node.Title ?? "Collapsed Probe", 10.6, FontWeights.SemiBold, Brushes.White, WidgetTheme.FontMono));
                pillBox.Child = isoRow;
                pillBox.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
                {
                    e.Handled = true;
                    _collapsedIsolatedIds.Remove(capturedIsoId);
                    if (_currentReport != null) RenderTopDownFlowGraph(_currentReport);
                };
                Canvas.SetLeft(pillBox, rect.Left);
                Canvas.SetTop(pillBox, rect.Top);
                _camera.NodeLayer.Children.Add(pillBox);
                _liveNodeBoxes[node.Id] = pillBox;
                return;
            }

            string dragTip = "Click to select (click again or hit Inspect for full details) · Ctrl+Click multi-select · Drag to move in formation · [−] tucks into [+] port" +
                (node.Pid > 0 && node.Kind != "Target" ? " · Double-click to pivot investigation" : "");

            Border box = new Border
            {
                Width = rect.Width,
                Height = rect.Height,
                Background = bg,
                BorderBrush = border,
                BorderThickness = new Thickness(normalThick),
                CornerRadius = radius,
                Padding = new Thickness(0),
                ClipToBounds = true,
                Cursor = Cursors.Hand,
                ToolTip = dragTip
            };

            bool isPointerDown = false;
            bool hasDragged = false;
            bool wasAlreadySingleSelected = false;
            Point downViewportPt = new Point();
            Point dragStartWorldPt = new Point();
            Dictionary<string, Rect> groupStartRects = new Dictionary<string, Rect>(StringComparer.OrdinalIgnoreCase);

            string capturedId = node.Id;
            ForensicGraphNode capturedNode = node;
            int pivotPid = node.Pid;
            string pivotTitle = node.Title;
            bool canPivot = (node.Pid > 0 && node.Kind != "Target" && _requestInvestigation != null);
            Brush normalBorder = border;

            box.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
                bool ctrlHeld = (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control;
                bool shiftHeld = (Keyboard.Modifiers & ModifierKeys.Shift) == ModifierKeys.Shift;

                if (e.ClickCount == 2)
                {
                    isPointerDown = false;
                    if (canPivot)
                    {
                        CloseExpandedGraphNodePopup();
                        string cleanName = pivotTitle;
                        int paren = cleanName.IndexOf('(');
                        if (paren > 0) cleanName = cleanName.Substring(0, paren).Trim();
                        SetSearchTargetDisplay(pivotPid, cleanName, "");
                        _requestInvestigation(pivotPid, cleanName, "");
                    }
                    else
                    {
                        ShowExpandedGraphNodePopup(capturedNode, bg, normalBorder, subFg, calloutFg);
                    }
                    return;
                }

                if (ctrlHeld || shiftHeld)
                {
                    if (_selectedNodeIds.Contains(capturedId))
                    {
                        _selectedNodeIds.Remove(capturedId);
                        if (string.Equals(_primarySelectedNodeId, capturedId, StringComparison.OrdinalIgnoreCase))
                        {
                            _primarySelectedNodeId = null;
                        }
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
                    if ((curVpPt - downViewportPt).Length < 5.0)
                    {
                        return;
                    }
                    hasDragged = true;
                    _camera.AutoFit = false;
                    box.Cursor = Cursors.SizeAll;
                }

                Point curWorld = _camera.ScreenToWorld(curVpPt);
                double rawDx = curWorld.X - dragStartWorldPt.X;
                double rawDy = curWorld.Y - dragStartWorldPt.Y;

                Rect anchorStart = groupStartRects[capturedId];
                double candLeft = anchorStart.Left + rawDx;
                double candTop = anchorStart.Top + rawDy;

                double snappedLeft, snappedTop;
                double? guideX, guideY;
                ComputeMagneticNodeSnap(capturedId, new Rect(candLeft, candTop, anchorStart.Width, anchorStart.Height), out snappedLeft, out snappedTop, out guideX, out guideY);

                double finalDx = snappedLeft - anchorStart.Left;
                double finalDy = snappedTop - anchorStart.Top;

                foreach (KeyValuePair<string, Rect> kv in groupStartRects)
                {
                    Rect sr = kv.Value;
                    SetGraphNodePosition(kv.Key, new Rect(Math.Round(sr.Left + finalDx), Math.Round(sr.Top + finalDy), sr.Width, sr.Height));
                }

                _camera.ShowSnapGuides(guideX, guideY, ComputeVisibleWorldBounds());
                PositionAllPortPlusBadges();
                RedrawGraphEdges(_currentReport);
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

                if (!hasDragged)
                {
                    if (wasAlreadySingleSelected && !_camera.MarqueeModeEnabled)
                    {
                        ShowExpandedGraphNodePopup(capturedNode, bg, normalBorder, subFg, calloutFg);
                    }
                    else
                    {
                        UpdateSelectionVisuals();
                    }
                }
                else
                {
                    foreach (string movedId in groupStartRects.Keys)
                    {
                        Rect curR;
                        if (_liveNodeRects.TryGetValue(movedId, out curR))
                        {
                            SaveCustomPositionForActiveViewpoint(movedId, new Point(curR.Left, curR.Top));
                        }
                    }
                    if (_refreshPopoutGraphCallback != null)
                    {
                        _refreshPopoutGraphCallback();
                    }
                }
            };

            box.MouseRightButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
            };
            box.MouseRightButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
                OpenNodeCollapseExpandContextMenu(capturedNode, box);
            };

            Grid cardHost = new Grid();
            Grid inner = new Grid { Margin = new Thickness(10, 5, 8, 5), ClipToBounds = true };
            inner.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            inner.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Grid topHdr = new Grid();
            topHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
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
                Margin = new Thickness(6, 0, 0, 0),
                VerticalAlignment = VerticalAlignment.Top,
                Cursor = Cursors.Hand,
                ToolTip = _nodeParentMap.ContainsKey(node.Id)
                    ? "Collapse this card & leg into the previous card's glowing [+] connector port"
                    : "Collapse downstream child legs into this card's glowing [+] port",
                Child = collapseGlyph
            };
            collapseBtn.MouseEnter += delegate { collapseBtn.BorderBrush = normalBorder; collapseGlyph.Foreground = Brushes.White; };
            collapseBtn.MouseLeave += delegate { collapseBtn.BorderBrush = WidgetTheme.BrushBorder; collapseGlyph.Foreground = WidgetTheme.BrushTextSecondary; };
            collapseBtn.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
                CollapseGraphNodeLeg(capturedId);
            };
            collapseBtn.MouseLeftButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
            };
            SetColumn(collapseBtn, 1);
            topHdr.Children.Add(collapseBtn);

            SetRow(topHdr, 0);
            inner.Children.Add(topHdr);

            StackPanel detailStack = new StackPanel { VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 1.5, 4, 0) };
            bool startTall = rect.Height >= 88.0;
            TextBlock tSub = null;
            TextBlock d1 = null;
            TextBlock d2 = null;

            if (!string.IsNullOrEmpty(node.Subtitle))
            {
                tSub = WidgetTheme.MakeSingleLineText(node.Subtitle, 10.2, FontWeights.SemiBold, subFg, WidgetTheme.FontUi);
                if (startTall) tSub.TextWrapping = TextWrapping.Wrap;
                detailStack.Children.Add(tSub);
            }

            if (!string.IsNullOrEmpty(node.DetailLine1))
            {
                d1 = WidgetTheme.MakeSingleLineText(node.DetailLine1, 9.8, FontWeights.Normal, FrozenBrush(168, 184, 202), WidgetTheme.FontMono);
                if (startTall) d1.TextWrapping = TextWrapping.Wrap;
                detailStack.Children.Add(d1);
            }

            if (!string.IsNullOrEmpty(node.DetailLine2))
            {
                d2 = WidgetTheme.MakeSingleLineText(node.DetailLine2, 9.8, FontWeights.Normal, FrozenBrush(142, 160, 180), WidgetTheme.FontMono);
                if (startTall) d2.TextWrapping = TextWrapping.Wrap;
                detailStack.Children.Add(d2);
            }

            SetRow(detailStack, 1);
            inner.Children.Add(detailStack);
            cardHost.Children.Add(inner);

            // Edge & Corner Resize Thumbs
            Thumb rightResizeThumb = new Thumb
            {
                Width = 6,
                Margin = new Thickness(0, 20, 0, 12),
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Stretch,
                Opacity = 0.01,
                Background = Brushes.Transparent,
                Cursor = Cursors.SizeWE
            };
            WireGraphNodeResizeThumb(capturedId, box, rightResizeThumb, true, false, tTitle, tSub, d1, d2);
            cardHost.Children.Add(rightResizeThumb);

            Thumb bottomResizeThumb = new Thumb
            {
                Height = 6,
                Margin = new Thickness(0, 0, 13, 0),
                HorizontalAlignment = HorizontalAlignment.Stretch,
                VerticalAlignment = VerticalAlignment.Bottom,
                Opacity = 0.01,
                Background = Brushes.Transparent,
                Cursor = Cursors.SizeNS
            };
            WireGraphNodeResizeThumb(capturedId, box, bottomResizeThumb, false, true, tTitle, tSub, d1, d2);
            cardHost.Children.Add(bottomResizeThumb);

            Grid cornerResizeHost = new Grid
            {
                Width = 13,
                Height = 13,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Bottom
            };
            cornerResizeHost.Children.Add(new TextBlock
            {
                Text = "◢",
                FontFamily = WidgetTheme.FontMono,
                FontSize = 8.5,
                FontWeight = FontWeights.Bold,
                Foreground = subFg,
                Opacity = 0.65,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Bottom,
                Margin = new Thickness(0, 0, 2, 1),
                IsHitTestVisible = false
            });
            Thumb cornerResizeThumb = new Thumb
            {
                Opacity = 0.01,
                Background = Brushes.Transparent,
                Cursor = Cursors.SizeNWSE
            };
            WireGraphNodeResizeThumb(capturedId, box, cornerResizeThumb, true, true, tTitle, tSub, d1, d2);
            cornerResizeHost.Children.Add(cornerResizeThumb);
            cardHost.Children.Add(cornerResizeHost);

            box.Child = cardHost;
            Canvas.SetLeft(box, rect.Left);
            Canvas.SetTop(box, rect.Top);
            Panel.SetZIndex(box, 20);
            _camera.NodeLayer.Children.Add(box);
            _liveNodeBoxes[node.Id] = box;

            // Glowing Gold "+" / "+N" Outgoing Connector Port Pill Badge
            TextBlock portPlusTxt = WidgetTheme.MakeSingleLineText("+", 11.2, FontWeights.Bold, BrushGoldSelect, WidgetTheme.FontMono);
            portPlusTxt.HorizontalAlignment = HorizontalAlignment.Center;
            Border innerGoldPill = new Border
            {
                Background = BrushGoldPortFill,
                BorderBrush = BrushGoldSelect,
                BorderThickness = new Thickness(1.6),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(7, 1, 7, 1.5),
                MinWidth = 22,
                Child = portPlusTxt
            };
            Border outerGlowHost = new Border
            {
                Background = BrushGoldGlowRing,
                CornerRadius = new CornerRadius(12),
                Padding = new Thickness(2.2),
                Visibility = Visibility.Collapsed,
                Cursor = Cursors.Hand,
                Child = innerGoldPill
            };
            outerGlowHost.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
                ExpandAllFoldedChildrenOfParent(capturedId);
            };
            outerGlowHost.MouseLeftButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
            };
            outerGlowHost.MouseRightButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
            };
            outerGlowHost.MouseRightButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
                OpenNodeCollapseExpandContextMenu(capturedNode, outerGlowHost);
            };
            Panel.SetZIndex(outerGlowHost, 85);
            _camera.NodeLayer.Children.Add(outerGlowHost);
            _portPlusBadges[node.Id] = new PortPlusBadgeInfo
            {
                Pill = outerGlowHost,
                Label = portPlusTxt,
                HorizontalPort = false
            };
        }

        private void ComputeMagneticNodeSnap(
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

                // Left-to-Left, Right-to-Right, Center-X
                double dLeft = Math.Abs(candidate.Left - o.Left);
                if (dLeft <= MagneticSnapPx && dLeft < bestDx)
                {
                    bestDx = dLeft;
                    snappedLeft = o.Left;
                    guideX = o.Left;
                }
                double dRight = Math.Abs(candidate.Right - o.Right);
                if (dRight <= MagneticSnapPx && dRight < bestDx)
                {
                    bestDx = dRight;
                    snappedLeft = o.Right - candidate.Width;
                    guideX = o.Right;
                }
                double dCx = Math.Abs(candCx - oCx);
                if (dCx <= MagneticSnapPx && dCx < bestDx)
                {
                    bestDx = dCx;
                    snappedLeft = oCx - (candidate.Width * 0.5);
                    guideX = oCx;
                }

                // Top-to-Top, Bottom-to-Bottom, Center-Y
                double dTop = Math.Abs(candidate.Top - o.Top);
                if (dTop <= MagneticSnapPx && dTop < bestDy)
                {
                    bestDy = dTop;
                    snappedTop = o.Top;
                    guideY = o.Top;
                }
                double dBot = Math.Abs(candidate.Bottom - o.Bottom);
                if (dBot <= MagneticSnapPx && dBot < bestDy)
                {
                    bestDy = dBot;
                    snappedTop = o.Bottom - candidate.Height;
                    guideY = o.Bottom;
                }
                double dCy = Math.Abs(candCy - oCy);
                if (dCy <= MagneticSnapPx && dCy < bestDy)
                {
                    bestDy = dCy;
                    snappedTop = oCy - (candidate.Height * 0.5);
                    guideY = oCy;
                }
            }
        }

        private void WireGraphNodeResizeThumb(
            string nodeId,
            Border box,
            Thumb thumb,
            bool resizeW,
            bool resizeH,
            TextBlock tTitle,
            TextBlock tSub,
            TextBlock d1,
            TextBlock d2)
        {
            double rawW = 0.0;
            double rawH = 0.0;

            thumb.DragStarted += delegate
            {
                _camera.AutoFit = false;
                Rect curR = _liveNodeRects[nodeId];
                rawW = curR.Width;
                rawH = curR.Height;
                Panel.SetZIndex(box, 110);
                box.BorderBrush = Brushes.White;
            };

            thumb.DragDelta += delegate(object s, DragDeltaEventArgs e)
            {
                if (resizeW)
                {
                    rawW = WidgetTheme.ClampSafe(rawW + e.HorizontalChange, 150.0, 960.0);
                }
                if (resizeH)
                {
                    rawH = WidgetTheme.ClampSafe(rawH + e.VerticalChange, 38.0, 560.0);
                }

                double nw = Math.Round(rawW);
                double nh = Math.Round(rawH);
                box.Width = nw;
                box.Height = nh;

                Rect curR = _liveNodeRects[nodeId];
                Rect nextR = new Rect(curR.Left, curR.Top, nw, nh);
                _liveNodeRects[nodeId] = nextR;
                _customGraphNodeSizes[nodeId] = new Size(nw, nh);

                bool wrapLines = nh >= 84.0;
                if (tTitle != null) tTitle.TextWrapping = nh >= 104.0 ? TextWrapping.Wrap : TextWrapping.NoWrap;
                if (tSub != null) tSub.TextWrapping = wrapLines ? TextWrapping.Wrap : TextWrapping.NoWrap;
                if (d1 != null) d1.TextWrapping = wrapLines ? TextWrapping.Wrap : TextWrapping.NoWrap;
                if (d2 != null) d2.TextWrapping = wrapLines ? TextWrapping.Wrap : TextWrapping.NoWrap;

                PositionAllPortPlusBadges();
                RedrawGraphEdges(_currentReport);
            };

            thumb.DragCompleted += delegate
            {
                Panel.SetZIndex(box, 20);
                UpdateSelectionVisuals();
                PositionAllPortPlusBadges();
                RedrawGraphEdges(_currentReport);
            };
        }

        private void OpenNodeCollapseExpandContextMenu(ForensicGraphNode node, UIElement placementTarget)
        {
            OpenNodeCollapseExpandContextMenu(node, placementTarget, null);
        }

        private void OpenNodeCollapseExpandContextMenu(ForensicGraphNode node, UIElement placementTarget, LiveMapPopoutWindow hostPopout)
        {
            if (node == null) return;

            ContextMenu menu = BuildDarkGraphContextMenu();

            string inspectId = node.Id;
            if (node.Pid > 0 && node.Kind != "Target" && _requestInvestigation != null)
            {
                int pivPid = node.Pid;
                string pivName = node.Title ?? "";
                int pr = pivName.IndexOf('(');
                if (pr > 0) pivName = pivName.Substring(0, pr).Trim();
                menu.Items.Add(BuildDarkGraphMenuItem("Analyze Process, Service, Registry & Binary (" + pivName + ")", WidgetTheme.BrushEmerald, true, delegate
                {
                    SetSearchTargetDisplay(pivPid, pivName, "");
                    _requestInvestigation(pivPid, pivName, "");
                }));
            }
            menu.Items.Add(BuildDarkGraphMenuItem("Inspect Full Card Details (Copy & Screenshot)", WidgetTheme.BrushCyan, true, delegate
            {
                if (hostPopout != null && hostPopout.IsLoaded)
                {
                    OpenForensicNodeModalInPopout(hostPopout, node);
                }
                else
                {
                    OpenNodeDetailShowcase(inspectId);
                }
            }));
            if (_currentReport != null && _currentReport.ExecutableExists)
            {
                menu.Items.Add(BuildDarkGraphMenuItem("Analyze Current Binary on VirusTotal", WidgetTheme.BrushCrimsonBright, true, delegate
                {
                    OpenVirusTotalForCurrentBinary(null);
                }));
            }
            menu.Items.Add(BuildDarkGraphMenuSeparator());

            List<string> foldedHere = new List<string>();
            List<string> kids;
            if (_nodeChildrenMap.TryGetValue(node.Id, out kids))
            {
                for (int i = 0; i < kids.Count; i++)
                {
                    if (_collapsedNodeIds.Contains(kids[i]))
                    {
                        foldedHere.Add(kids[i]);
                    }
                }
            }

            if (foldedHere.Count > 0)
            {
                int totalCardsHere = 0;
                for (int i = 0; i < foldedHere.Count; i++)
                {
                    string cid = foldedHere[i];
                    ForensicGraphNode childNode;
                    _graphNodeLookup.TryGetValue(cid, out childNode);
                    int subCount = CountDescendantNodes(cid);
                    totalCardsHere += 1 + subCount;

                    string childLabel = childNode != null && !string.IsNullOrEmpty(childNode.Title) ? childNode.Title : cid;
                    string itemText = subCount > 0
                        ? string.Format("Expand \"{0}\" (+{1} sub-card{2})", childLabel, subCount, subCount == 1 ? "" : "s")
                        : string.Format("Expand \"{0}\"", childLabel);

                    string capturedChildId = cid;
                    menu.Items.Add(BuildDarkGraphMenuItem(itemText, WidgetTheme.BrushEmerald, true, delegate
                    {
                        ExpandCollapsedGraphNodeLeg(capturedChildId, true);
                    }));
                }

                if (foldedHere.Count > 1)
                {
                    menu.Items.Add(BuildDarkGraphMenuSeparator());
                    List<string> copyFolded = new List<string>(foldedHere);
                    menu.Items.Add(BuildDarkGraphMenuItem(
                        string.Format("Expand All Collapsed Legs Folded Here ({0} legs · {1} cards)", foldedHere.Count, totalCardsHere),
                        BrushGoldSelect,
                        true,
                        delegate
                        {
                            for (int k = 0; k < copyFolded.Count; k++)
                            {
                                RemoveSubtreeFromCollapsedSet(copyFolded[k]);
                            }
                            SyncCollapsedGraphVisibility();
                        }));
                }
            }
            else
            {
                menu.Items.Add(BuildDarkGraphMenuItem("No collapsed cards tucked into this card", WidgetTheme.BrushTextMuted, false, null));
            }

            if (_nodeParentMap.ContainsKey(node.Id))
            {
                menu.Items.Add(BuildDarkGraphMenuSeparator());
                int selfSubs = CountDescendantNodes(node.Id);
                string collapseLabel = selfSubs > 0
                    ? string.Format("Collapse \"{0}\" (+{1} sub-card{2})", node.Title, selfSubs, selfSubs == 1 ? "" : "s")
                    : string.Format("Collapse \"{0}\"", node.Title);
                string selfId = node.Id;
                menu.Items.Add(BuildDarkGraphMenuItem(collapseLabel, WidgetTheme.BrushAmber, true, delegate
                {
                    CollapseGraphNodeLeg(selfId);
                }));
            }

            if (_collapsedNodeIds.Count > foldedHere.Count)
            {
                menu.Items.Add(BuildDarkGraphMenuSeparator());
                menu.Items.Add(BuildDarkGraphMenuItem("Expand All Collapsed Cards in Graph", WidgetTheme.BrushCyan, true, delegate
                {
                    _collapsedNodeIds.Clear();
                    _collapsedIsolatedIds.Clear();
                    SyncCollapsedGraphVisibility();
                }));
            }

            menu.Items.Add(BuildDarkGraphMenuSeparator());
            menu.Items.Add(BuildDarkGraphMenuItem("Reset Map to Default (Tiered Flow & Auto-Fit)", WidgetTheme.BrushAmberBright, true, delegate
            {
                ResetMapToDefault();
            }));

            menu.PlacementTarget = placementTarget;
            menu.Placement = PlacementMode.Bottom;
            menu.IsOpen = true;
        }

        private static ContextMenu BuildDarkGraphContextMenu()
        {
            ContextMenu cm = new ContextMenu
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(1.2),
                Padding = new Thickness(4)
            };

            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.SetValue(Border.BackgroundProperty, WidgetTheme.BrushCardBg);
            bd.SetValue(Border.BorderBrushProperty, WidgetTheme.BrushCyan);
            bd.SetValue(Border.BorderThicknessProperty, new Thickness(1.2));
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(6));
            bd.SetValue(Border.PaddingProperty, new Thickness(4));

            FrameworkElementFactory sp = new FrameworkElementFactory(typeof(StackPanel));
            sp.SetValue(Panel.IsItemsHostProperty, true);
            sp.SetValue(KeyboardNavigation.DirectionalNavigationProperty, KeyboardNavigationMode.Cycle);
            bd.AppendChild(sp);

            ControlTemplate tmpl = new ControlTemplate(typeof(ContextMenu));
            tmpl.VisualTree = bd;
            cm.Template = tmpl;
            return cm;
        }

        private static Border BuildDarkGraphMenuSeparator()
        {
            return new Border
            {
                Height = 1,
                Background = WidgetTheme.BrushBorder,
                Margin = new Thickness(4, 3, 4, 3),
                IsHitTestVisible = false
            };
        }

        private static MenuItem BuildDarkGraphMenuItem(string text, Brush fg, bool enabled, RoutedEventHandler onClick)
        {
            MenuItem mi = new MenuItem
            {
                Header = text,
                Foreground = fg ?? WidgetTheme.BrushTextPrimary,
                IsEnabled = enabled,
                Cursor = enabled ? Cursors.Hand : Cursors.Arrow
            };
            if (onClick != null)
            {
                mi.Click += onClick;
            }

            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "ItemBd";
            bd.SetValue(Border.BackgroundProperty, Brushes.Transparent);
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(4));
            bd.SetValue(Border.PaddingProperty, new Thickness(10, 5, 12, 5));

            FrameworkElementFactory tb = new FrameworkElementFactory(typeof(TextBlock));
            tb.SetValue(TextBlock.TextProperty, text);
            tb.SetValue(TextBlock.FontFamilyProperty, WidgetTheme.FontUi);
            tb.SetValue(TextBlock.FontSizeProperty, 11.5);
            tb.SetValue(TextBlock.FontWeightProperty, enabled ? FontWeights.SemiBold : FontWeights.Normal);
            tb.SetValue(TextBlock.ForegroundProperty, new TemplateBindingExtension(Control.ForegroundProperty));
            tb.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            bd.AppendChild(tb);

            ControlTemplate tmpl = new ControlTemplate(typeof(MenuItem));
            tmpl.VisualTree = bd;

            if (enabled)
            {
                Trigger hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
                hover.Setters.Add(new Setter(Border.BackgroundProperty, WidgetTheme.BrushRowSelectBg, "ItemBd"));
                tmpl.Triggers.Add(hover);
            }

            mi.Template = tmpl;
            return mi;
        }

        private static void DrawArrowheadOn(Canvas edgeLayer, Point tip, Vector direction, Brush fill, double opacity)
        {
            if (direction.Length < 0.001) direction = new Vector(0, 1);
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

        private static void DrawEdgePillLabelOn(Canvas edgeLayer, Point center, string text, Brush accent, double opacity)
        {
            Border tag = new Border
            {
                Background = WidgetTheme.BrushWindowBg,
                BorderBrush = accent,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 1.5, 6, 1.5),
                Opacity = opacity
            };
            TextBlock tb = WidgetTheme.MakeSingleLineText(text, 9.8, FontWeights.Bold, accent, WidgetTheme.FontUi);
            tag.Child = tb;
            double estW = (text.Length * 6.0) + 14;
            Canvas.SetLeft(tag, center.X - (estW / 2.0));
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

            double x = (uuu * p0.X) + (3 * uu * t * p1.X) + (3 * u * tt * p2.X) + (ttt * p3.X);
            double y = (uuu * p0.Y) + (3 * uu * t * p1.Y) + (3 * u * tt * p2.Y) + (ttt * p3.Y);
            return new Point(x, y);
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

        private static TextBlock AddMetricCell(Grid host, int col, string label, string val, Brush valBrush)
        {
            StackPanel sp = new StackPanel { Margin = new Thickness(0, 0, 8, 2) };
            sp.Children.Add(WidgetTheme.MakeSingleLineText(label, 10.1, FontWeights.SemiBold, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi));
            TextBlock tb = WidgetTheme.MakeSingleLineText(val, 11.4, FontWeights.Bold, valBrush, WidgetTheme.FontMono);
            sp.Children.Add(tb);
            SetColumn(sp, col);
            host.Children.Add(sp);
            return tb;
        }

        private static TextBlock AddKeyValRow(StackPanel parent, string label, string val, Brush valBrush, bool allowWrap)
        {
            Grid g = new Grid { Margin = new Thickness(0, 2, 0, 2) };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(122) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            TextBlock lbl = WidgetTheme.MakeSingleLineText(label, 10.4, FontWeights.SemiBold, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            lbl.VerticalAlignment = VerticalAlignment.Top;
            TextBlock tb;
            if (allowWrap)
            {
                tb = new TextBlock
                {
                    Text = val,
                    FontSize = 10.8,
                    Foreground = valBrush,
                    FontFamily = WidgetTheme.FontUi,
                    TextWrapping = TextWrapping.Wrap
                };
            }
            else
            {
                tb = WidgetTheme.MakeSingleLineText(val, 10.8, FontWeights.SemiBold, valBrush, WidgetTheme.FontMono);
            }
            SetColumn(lbl, 0);
            SetColumn(tb, 1);
            g.Children.Add(lbl);
            g.Children.Add(tb);
            parent.Children.Add(g);
            return tb;
        }

        private void CopyCurrentDossier()
        {
            ProcessForensicReport r = _currentReport;
            if (r == null)
            {
                if (_setFooterNotice != null) _setFooterNotice("Select an observed process first to copy its forensic dossier.");
                return;
            }
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("=== WinSecurePC Endpoint Process Forensic Dossier ===");
            sb.AppendLine("Process Name:        " + r.ProcessName + " (" + r.ProcessStatus + ")");
            sb.AppendLine("Process ID (PID):    " + r.ProcessId);
            sb.AppendLine("Parent PID (PPID):   " + r.ParentProcessDisplay);
            sb.AppendLine("Executable Path:     " + r.ExecutablePath);
            sb.AppendLine("Command Executed:    " + r.CommandLine);
            sb.AppendLine("Signature / Version: " + r.SignatureSummary + " | " + r.FileVersion);
            sb.AppendLine("SHA-256:             " + r.Sha256Hash);
            sb.AppendLine("Service / App Role:  " + r.AssociatedService);
            if (!string.IsNullOrEmpty(r.WebsiteVisitedSummary))
            {
                sb.AppendLine("Website Accessed:    " + r.WebsiteVisitedSummary);
                sb.AppendLine("Trigger Cause:       " + r.WebTriggerSummary);
                sb.AppendLine("Ad & Creative ID:    " + (r.AdIdSummary ?? "—"));
                sb.AppendLine("Page Frame / Iframe: " + (r.PageFrameSummary ?? "—"));
            }
            sb.AppendLine("Details:             " + r.ServiceDescription);
            sb.AppendLine("Install Date:        " + r.InstallDate);
            sb.AppendLine("Install Time:        " + r.InstallTime);
            sb.AppendLine("Installed By:        " + r.InstalledByAccount + " (" + r.InstallSourceNote + ")");
            sb.AppendLine("Execution History:   " + r.RunCountSummary);
            sb.AppendLine("Last Executed:       " + r.LastExecutedLocal);
            Clipboard.SetText(sb.ToString());
            if (_setFooterNotice != null) _setFooterNotice("Copied structured forensic dossier to clipboard.");
        }

        // =========================================================================
        // EXPANDED FLOW-GRAPH NODE POPUP (SCROLLABLE FULL DATA + COPY + SCREENSHOT + X / CLICK-OFF)
        // =========================================================================
        private void BuildNodeDetailPopupOverlay()
        {
            _nodePopupOverlay = new Grid
            {
                Background = new SolidColorBrush(Color.FromArgb(172, 4, 8, 18)),
                Visibility = Visibility.Collapsed
            };
            SetRow(_nodePopupOverlay, 0);
            SetRowSpan(_nodePopupOverlay, 2);
            Panel.SetZIndex(_nodePopupOverlay, 3500);

            _nodePopupOverlay.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (_nodePopupCard != null && !_nodePopupCard.IsMouseOver)
                {
                    e.Handled = true;
                    CloseExpandedGraphNodePopup();
                }
            };

            if (_ownerWindow != null)
            {
                _ownerWindow.PreviewMouseDown += delegate(object s, MouseButtonEventArgs e)
                {
                    if (_nodePopupOverlay != null &&
                        _nodePopupOverlay.Visibility == Visibility.Visible &&
                        _nodePopupCard != null &&
                        !_nodePopupCard.IsMouseOver)
                    {
                        CloseExpandedGraphNodePopup();
                    }
                };
            }

            _nodePopupCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(2.0),
                CornerRadius = new CornerRadius(10),
                MinWidth = 560,
                MaxWidth = 920,
                MaxHeight = 560,
                Margin = new Thickness(24, 16, 24, 16),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                ClipToBounds = true
            };
            _nodePopupCard.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
            };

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
            _nodePopupCalloutText = WidgetTheme.MakeSingleLineText("FORENSIC GRAPH CARD", 10.0, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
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
                FontSize = 11.8,
                FontWeight = FontWeights.SemiBold,
                Foreground = WidgetTheme.BrushTextSecondary,
                TextWrapping = TextWrapping.Wrap
            };
            titleCol.Children.Add(_nodePopupCalloutText);
            titleCol.Children.Add(_nodePopupTitleText);
            titleCol.Children.Add(_nodePopupSubtitleText);
            SetColumn(titleCol, 0);
            hdrGrid.Children.Add(titleCol);

            StackPanel btnBar = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Top
            };

            _nodePopupCopyBtn = WidgetTheme.MakeTacticalButton("Copy", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(11, 4, 11, 4));
            _nodePopupCopyBtn.Margin = new Thickness(0, 0, 6, 0);
            _nodePopupCopyBtn.Click += delegate { CopyActivePopupNodeToClipboard(); };

            Button screenshotBtn = WidgetTheme.MakeTacticalButton("Screenshot", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(11, 4, 11, 4));
            screenshotBtn.Margin = new Thickness(0, 0, 8, 0);
            screenshotBtn.Click += delegate { SaveActivePopupNodeScreenshotInteractive(); };

            Button closeXBtn = WidgetTheme.MakeTacticalButton("X", WidgetTheme.BrushCrimson, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushCrimson, new Thickness(10, 4, 10, 4));
            closeXBtn.Click += delegate { CloseExpandedGraphNodePopup(); };

            btnBar.Children.Add(_nodePopupCopyBtn);
            btnBar.Children.Add(screenshotBtn);
            btnBar.Children.Add(closeXBtn);
            SetColumn(btnBar, 1);
            hdrGrid.Children.Add(btnBar);

            _nodePopupHeaderBorder.Child = hdrGrid;
            SetRow(_nodePopupHeaderBorder, 0);
            cardLayout.Children.Add(_nodePopupHeaderBorder);

            ScrollViewer bodyScroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Padding = new Thickness(14, 12, 14, 14),
                Background = WidgetTheme.BrushInputBg
            };

            _nodePopupBodyBox = new TextBox
            {
                IsReadOnly = true,
                BorderThickness = new Thickness(0),
                Background = Brushes.Transparent,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.8,
                TextWrapping = TextWrapping.Wrap,
                AcceptsReturn = true
            };
            bodyScroll.Content = _nodePopupBodyBox;
            SetRow(bodyScroll, 1);
            cardLayout.Children.Add(bodyScroll);

            _nodePopupCard.Child = cardLayout;
            _nodePopupOverlay.Children.Add(_nodePopupCard);
            Children.Add(_nodePopupOverlay);
        }

        private static string BuildCompleteNodeDetailsPayload(ForensicGraphNode node)
        {
            if (node == null) return "";
            if (!string.IsNullOrEmpty(node.FullDetailsText))
            {
                return node.FullDetailsText;
            }
            if (!string.IsNullOrEmpty(node.Tooltip))
            {
                return node.Tooltip;
            }
            StringBuilder sb = new StringBuilder();
            if (!string.IsNullOrEmpty(node.DetailLine1)) sb.AppendLine(node.DetailLine1);
            if (!string.IsNullOrEmpty(node.DetailLine2)) sb.AppendLine(node.DetailLine2);
            return sb.ToString().TrimEnd();
        }

        private void ShowExpandedGraphNodePopup(
            ForensicGraphNode node,
            Brush headerBg,
            Brush borderBrush,
            Brush subtitleBrush,
            Brush calloutBrush)
        {
            if (node == null || _nodePopupOverlay == null) return;
            _activePopupNode = node;

            double maxH = ActualHeight > 220 ? Math.Max(320.0, ActualHeight - 28.0) : 540.0;
            double maxW = ActualWidth > 400 ? Math.Min(960.0, Math.Max(560.0, ActualWidth - 48.0)) : 880.0;
            _nodePopupCard.MaxHeight = maxH;
            _nodePopupCard.MaxWidth = maxW;

            _nodePopupCard.BorderBrush = borderBrush ?? WidgetTheme.BrushCyan;
            _nodePopupHeaderBorder.Background = headerBg ?? WidgetTheme.BrushHeaderBg;
            _nodePopupHeaderBorder.BorderBrush = borderBrush ?? WidgetTheme.BrushCyan;

            _nodePopupCalloutText.Text = !string.IsNullOrEmpty(node.Callout) ? node.Callout : "FORENSIC FLOW GRAPH CARD";
            _nodePopupCalloutText.Foreground = calloutBrush ?? WidgetTheme.BrushCyan;

            _nodePopupTitleText.Text = node.Title ?? "—";
            _nodePopupSubtitleText.Text = node.Subtitle ?? "";
            _nodePopupSubtitleText.Visibility = string.IsNullOrEmpty(node.Subtitle) ? Visibility.Collapsed : Visibility.Visible;
            _nodePopupSubtitleText.Foreground = subtitleBrush ?? WidgetTheme.BrushTextSecondary;

            _nodePopupBodyBox.Text = BuildCompleteNodeDetailsPayload(node);

            Button resetCopy = WidgetTheme.MakeTacticalButton("Copy", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(11, 4, 11, 4));
            _nodePopupCopyBtn.Template = resetCopy.Template;

            _nodePopupOverlay.Visibility = Visibility.Visible;
            Focus();
        }

        public void CloseExpandedGraphNodePopup()
        {
            if (_nodePopupOverlay != null)
            {
                _nodePopupOverlay.Visibility = Visibility.Collapsed;
            }
            _activePopupNode = null;
        }

        public void OpenNodeDetailShowcase(string nodeId)
        {
            if (_currentReport == null || _currentReport.GraphNodes == null) return;
            for (int i = 0; i < _currentReport.GraphNodes.Count; i++)
            {
                ForensicGraphNode n = _currentReport.GraphNodes[i];
                if (n != null && string.Equals(n.Id, nodeId, StringComparison.OrdinalIgnoreCase))
                {
                    Brush hBg, bBr, tFg, sBr, cBr;
                    CornerRadius rad;
                    ResolveForensicNodePalette(n, out hBg, out bBr, out tFg, out sBr, out cBr, out rad);
                    ShowExpandedGraphNodePopup(n, hBg, bBr, sBr, cBr);
                    return;
                }
            }
        }

        private void CopyActivePopupNodeToClipboard()
        {
            if (_activePopupNode == null) return;
            StringBuilder sb = new StringBuilder();
            if (!string.IsNullOrEmpty(_activePopupNode.Callout))
            {
                sb.AppendLine("=== " + _activePopupNode.Callout + " ===");
            }
            sb.AppendLine(_activePopupNode.Title ?? "—");
            if (!string.IsNullOrEmpty(_activePopupNode.Subtitle))
            {
                sb.AppendLine(_activePopupNode.Subtitle);
            }
            sb.AppendLine(new string('-', 60));
            sb.AppendLine(BuildCompleteNodeDetailsPayload(_activePopupNode));

            try
            {
                Clipboard.SetText(sb.ToString());
                Button okBtn = WidgetTheme.MakeTacticalButton("✓ Copied", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(11, 4, 11, 4));
                _nodePopupCopyBtn.Template = okBtn.Template;
                if (_setFooterNotice != null)
                {
                    _setFooterNotice("Copied full forensic card details to clipboard (" + (_activePopupNode.Title ?? "card") + ").");
                }
            }
            catch (Exception ex)
            {
                if (_setFooterNotice != null) _setFooterNotice("Clipboard copy error: " + ex.Message);
            }
        }

        private void SaveActivePopupNodeScreenshotInteractive()
        {
            if (_nodePopupCard == null || _activePopupNode == null) return;

            _nodePopupCard.UpdateLayout();
            int pxW = (int)Math.Max(320, Math.Ceiling(_nodePopupCard.ActualWidth));
            int pxH = (int)Math.Max(180, Math.Ceiling(_nodePopupCard.ActualHeight));

            DrawingVisual dv = new DrawingVisual();
            using (DrawingContext dc = dv.RenderOpen())
            {
                dc.DrawRectangle(WidgetTheme.BrushWindowBg, null, new Rect(0, 0, pxW, pxH));
                VisualBrush vb = new VisualBrush(_nodePopupCard)
                {
                    Stretch = Stretch.None,
                    AlignmentX = AlignmentX.Left,
                    AlignmentY = AlignmentY.Top
                };
                dc.DrawRectangle(vb, null, new Rect(0, 0, pxW, pxH));
            }

            RenderTargetBitmap rtb = new RenderTargetBitmap(pxW, pxH, 96, 96, PixelFormats.Pbgra32);
            rtb.Render(dv);

            string rawName = (_activePopupNode.Title ?? "ForensicCard");
            StringBuilder clean = new StringBuilder();
            for (int i = 0; i < rawName.Length && clean.Length < 34; i++)
            {
                char ch = rawName[i];
                if (char.IsLetterOrDigit(ch) || ch == '-' || ch == '_' || ch == '.') clean.Append(ch);
                else if (ch == ' ' || ch == ':') clean.Append('-');
            }
            string safeTag = clean.ToString().Trim('-');
            if (string.IsNullOrEmpty(safeTag)) safeTag = "Card";

            SaveFileDialog dlg = new SaveFileDialog
            {
                Title = "Save Forensic Card Screenshot",
                Filter = "PNG Image (*.png)|*.png",
                DefaultExt = ".png",
                AddExtension = true,
                OverwritePrompt = true,
                FileName = string.Format("WinSecurePC-{0}-{1}.png", safeTag, DateTime.Now.ToString("yyyyMMdd-HHmmss"))
            };

            bool? picked = _ownerWindow != null ? dlg.ShowDialog(_ownerWindow) : dlg.ShowDialog();
            if (picked == true && !string.IsNullOrEmpty(dlg.FileName))
            {
                try
                {
                    PngBitmapEncoder enc = new PngBitmapEncoder();
                    enc.Frames.Add(BitmapFrame.Create(rtb));
                    string dir = System.IO.Path.GetDirectoryName(dlg.FileName);
                    if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                    {
                        Directory.CreateDirectory(dir);
                    }
                    using (FileStream fs = new FileStream(dlg.FileName, FileMode.Create, FileAccess.Write))
                    {
                        enc.Save(fs);
                    }
                    if (_setFooterNotice != null)
                    {
                        _setFooterNotice("Saved forensic card screenshot -> " + dlg.FileName);
                    }
                }
                catch (Exception ex)
                {
                    if (_setFooterNotice != null)
                    {
                        _setFooterNotice("Failed to save card screenshot: " + ex.Message);
                    }
                }
            }
        }

        // =========================================================================
        // SCREENSHOT / SAVE CURRENTLY DISPLAYED FLOW GRAPH AS PHOTO
        // =========================================================================
        private RenderTargetBitmap RenderDisplayedFlowGraphBitmap()
        {
            if (_camera == null) return null;
            SyncCollapsedGraphVisibility();
            return _camera.ExportVisibleWorldBitmap();
        }

        public void SaveDisplayedFlowGraphToFile(string filePath)
        {
            if (string.IsNullOrEmpty(filePath)) return;
            RenderTargetBitmap rtb = RenderDisplayedFlowGraphBitmap();
            if (rtb == null) return;

            string dir = System.IO.Path.GetDirectoryName(filePath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            string ext = (System.IO.Path.GetExtension(filePath) ?? ".png").ToLowerInvariant();
            BitmapEncoder enc;
            if (ext == ".jpg" || ext == ".jpeg")
            {
                enc = new JpegBitmapEncoder { QualityLevel = 95 };
            }
            else
            {
                enc = new PngBitmapEncoder();
            }
            enc.Frames.Add(BitmapFrame.Create(rtb));
            using (FileStream fs = new FileStream(filePath, FileMode.Create, FileAccess.Write))
            {
                enc.Save(fs);
            }
        }

        private void SaveDisplayedFlowGraphPhotoInteractive()
        {
            RenderTargetBitmap rtb = RenderDisplayedFlowGraphBitmap();
            if (rtb == null) return;

            string procPart = (_currentReport != null && !string.IsNullOrEmpty(_currentReport.ProcessName))
                ? _currentReport.ProcessName
                : "FlowGraph";
            StringBuilder clean = new StringBuilder();
            for (int i = 0; i < procPart.Length && clean.Length < 28; i++)
            {
                char ch = procPart[i];
                if (char.IsLetterOrDigit(ch) || ch == '-' || ch == '_' || ch == '.') clean.Append(ch);
                else if (ch == ' ') clean.Append('-');
            }
            string safeTag = clean.ToString().Trim('-');
            if (string.IsNullOrEmpty(safeTag)) safeTag = "FlowGraph";

            SaveFileDialog dlg = new SaveFileDialog
            {
                Title = "Save Displayed Flow Graph as Photo",
                Filter = "PNG Image (*.png)|*.png|JPEG Image (*.jpg;*.jpeg)|*.jpg;*.jpeg",
                DefaultExt = ".png",
                AddExtension = true,
                OverwritePrompt = true,
                FileName = string.Format("WinSecurePC-FlowGraph-{0}-{1}.png", safeTag, DateTime.Now.ToString("yyyyMMdd-HHmmss"))
            };

            bool? picked = _ownerWindow != null ? dlg.ShowDialog(_ownerWindow) : dlg.ShowDialog();
            if (picked == true && !string.IsNullOrEmpty(dlg.FileName))
            {
                try
                {
                    string dir = System.IO.Path.GetDirectoryName(dlg.FileName);
                    if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                    {
                        Directory.CreateDirectory(dir);
                    }
                    string ext = (System.IO.Path.GetExtension(dlg.FileName) ?? ".png").ToLowerInvariant();
                    BitmapEncoder enc;
                    if (ext == ".jpg" || ext == ".jpeg")
                    {
                        enc = new JpegBitmapEncoder { QualityLevel = 95 };
                    }
                    else
                    {
                        enc = new PngBitmapEncoder();
                    }
                    enc.Frames.Add(BitmapFrame.Create(rtb));
                    using (FileStream fs = new FileStream(dlg.FileName, FileMode.Create, FileAccess.Write))
                    {
                        enc.Save(fs);
                    }
                    if (_setFooterNotice != null)
                    {
                        _setFooterNotice("Saved displayed Flow Graph photo -> " + dlg.FileName);
                    }
                }
                catch (Exception ex)
                {
                    if (_setFooterNotice != null)
                    {
                        _setFooterNotice("Failed to save Flow Graph photo: " + ex.Message);
                    }
                }
            }
        }
    }
}
