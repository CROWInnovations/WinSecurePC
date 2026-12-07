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
    /// Interactive Forensics Page featuring:
    /// - Magnetic "snap-in-place" movable & expandable cards persisted across reboots,
    /// - "Auto-Size Cards" button to fit all cards cleanly within available space,
    /// - Top-Down Process Execution, Registry, Website Visited & Triggered Connection Flow Chart with + / − zoom controls,
    /// - "VirusTotal Analyze" button opening the online VirusTotal Results Window.
    /// </summary>
    public sealed class ForensicsWorkspaceControl : Grid
    {
        private const double SnapThresholdPx = 15.0;
        private const double CardGapPx = 8.0;

        private sealed class CardInstance
        {
            public string Id;
            public Border Outer;
            public TextBlock LockBadge;
            public Button ExpandToggleBtn;
            public double X;
            public double Y;
            public double Width;
            public double Height;
            public int ZIndex;
            public double MinW;
            public double MinH;
        }

        private sealed class GridSortMemory
        {
            public string SortPath;
            public ListSortDirection Dir;
        }

        private readonly Window _ownerWindow;
        private readonly Action<int, string, string> _requestInvestigation;
        private readonly Action<string> _setFooterNotice;
        private readonly string _customLayoutPath;

        private Border _topBarBorder;
        private ComboBox _targetCombo;
        private TextBox _manualBox;
        private bool _comboUpdating;
        private bool _suppressManualAutoQuery;
        private DispatcherTimer _debounceTimer;

        private ScrollViewer _workspaceScroll;
        private Canvas _workspaceCanvas;
        private Line _snapGuideV;
        private Line _snapGuideH;

        private readonly List<CardInstance> _cards = new List<CardInstance>();
        private readonly Dictionary<string, CardInstance> _cardMap = new Dictionary<string, CardInstance>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<DataGrid, GridSortMemory> _sortMem = new Dictionary<DataGrid, GridSortMemory>();
        private bool _hasLoadedSavedLayout;
        private bool _initialProportionalFitApplied;
        private string _maximizedCardId;
        private int _topZCounter = 20;

        // Flow Chart Zoom, Pan & Draggable Node State
        private ScrollViewer _graphScroll;
        private Canvas _graphSurface;
        private Canvas _edgeLayer;
        private Canvas _nodeLayer;
        private ScaleTransform _graphScale;
        private double _zoomFactor = 1.0;
        private Button _zoomReadoutBtn;
        private TextBlock _graphSubtitleBadge;
        private bool _isPanningGraph;
        private Point _panStartMouse;
        private double _panStartHOff;
        private double _panStartVOff;
        private readonly Dictionary<string, Rect> _liveNodeRects = new Dictionary<string, Rect>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Border> _liveNodeBoxes = new Dictionary<string, Border>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, TextBlock> _liveNodeCallouts = new Dictionary<string, TextBlock>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _collapsedNodeIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _nodeParentMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, List<string>> _nodeChildrenMap = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, ForensicGraphNode> _graphNodeLookup = new Dictionary<string, ForensicGraphNode>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Border> _nodeFoldedBadgeBorders = new Dictionary<string, Border>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, TextBlock> _nodeFoldedBadgeTexts = new Dictionary<string, TextBlock>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Size> _customGraphNodeSizes = new Dictionary<string, Size>(StringComparer.OrdinalIgnoreCase);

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

        // Expanded Flow-Graph Node Full-Detail Popup Overlay (Click card to open; Click off or hit X to close; Copy + Screenshot)
        private Grid _nodePopupOverlay;
        private Border _nodePopupCard;
        private Border _nodePopupHeaderBorder;
        private TextBlock _nodePopupCalloutText;
        private TextBlock _nodePopupTitleText;
        private TextBlock _nodePopupSubtitleText;
        private TextBox _nodePopupBodyBox;
        private Button _nodePopupCopyBtn;
        private ForensicGraphNode _activePopupNode;
        private double _graphContentWidth = 600.0;
        private double _graphContentHeight = 160.0;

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

            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            _debounceTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(480) };
            _debounceTimer.Tick += delegate
            {
                _debounceTimer.Stop();
                TriggerAutoQueryFromManualBox();
            };

            BuildTopBar();
            BuildCardWorkspace();
            BuildNodeDetailPopupOverlay();
            LoadOrInitializeCardLayout();

            Focusable = true;
            PreviewKeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Escape && _nodePopupOverlay != null && _nodePopupOverlay.Visibility == Visibility.Visible)
                {
                    e.Handled = true;
                    CloseExpandedGraphNodePopup();
                }
            };

            _workspaceScroll.SizeChanged += OnWorkspaceHostSizeChanged;
            IsVisibleChanged += delegate
            {
                if (IsVisible)
                {
                    EnsureInitialFitIfNeeded();
                    Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(delegate
                    {
                        EnsureInitialFitIfNeeded();
                    }));
                }
            };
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
                Margin = new Thickness(0, 0, 0, 8)
            };

            Grid barGrid = new Grid();
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(245) });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock lblObs = WidgetTheme.MakeSingleLineText("Observed Process:", 11.0, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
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
            lblManual.Margin = new Thickness(10, 0, 6, 0);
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
                Margin = new Thickness(0, 0, 8, 0),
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

            Button autoSizeBtn = WidgetTheme.MakeTacticalButton("Auto-Size Cards", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 4, 10, 4));
            autoSizeBtn.Margin = new Thickness(0, 0, 6, 0);
            autoSizeBtn.ToolTip = "Automatically size and snap all Forensic cards cleanly into the available workspace";
            autoSizeBtn.Click += delegate { AutoSizeAllCardsNow(); };
            SetColumn(autoSizeBtn, 4);
            barGrid.Children.Add(autoSizeBtn);

            Button vtBtn = WidgetTheme.MakeTacticalButton("VirusTotal Analyze", WidgetTheme.BrushCrimson, WidgetTheme.BrushCrimsonDim, WidgetTheme.BrushCrimson, new Thickness(11, 4, 11, 4));
            vtBtn.Margin = new Thickness(0, 0, 6, 0);
            vtBtn.ToolTip = "Analyze or upload the investigated binary on VirusTotal and open the Results Window";
            vtBtn.Click += delegate { OpenVirusTotalForCurrentBinary(null); };
            SetColumn(vtBtn, 5);
            barGrid.Children.Add(vtBtn);

            Button copyBtn = WidgetTheme.MakeTacticalButton("Copy Dossier", WidgetTheme.BrushCyan, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 4, 10, 4));
            copyBtn.Click += delegate { CopyCurrentDossier(); };
            SetColumn(copyBtn, 6);
            barGrid.Children.Add(copyBtn);

            _topBarBorder = topBar;
            topBar.Child = barGrid;
            SetRow(topBar, 0);
            Children.Add(topBar);
        }

        private void BuildCardWorkspace()
        {
            _workspaceScroll = new ScrollViewer
            {
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                Background = Brushes.Transparent
            };

            _workspaceCanvas = new Canvas
            {
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Top
            };

            // Magnetic Snap Visual Guide Lines
            _snapGuideV = new Line
            {
                Stroke = WidgetTheme.BrushCyan,
                StrokeThickness = 1.4,
                StrokeDashArray = new DoubleCollection(new double[] { 4.0, 3.0 }),
                Visibility = Visibility.Collapsed
            };
            Panel.SetZIndex(_snapGuideV, 950);
            _workspaceCanvas.Children.Add(_snapGuideV);

            _snapGuideH = new Line
            {
                Stroke = WidgetTheme.BrushCyan,
                StrokeThickness = 1.4,
                StrokeDashArray = new DoubleCollection(new double[] { 4.0, 3.0 }),
                Visibility = Visibility.Collapsed
            };
            Panel.SetZIndex(_snapGuideH, 950);
            _workspaceCanvas.Children.Add(_snapGuideH);

            // Build Zoom Header Controls for Card 1 (Flow Chart)
            StackPanel zoomControls = BuildGraphZoomHeaderControls();

            // Card 1: Top-Down Process Execution, Registry, Website & Network Flow Graph
            UIElement graphContent = BuildFlowGraphCardBody();
            CreateMovableCard(
                "card_graph",
                "PROCESS EXECUTION, REGISTRY, WEBSITE & TRIGGERED FLOW GRAPH",
                WidgetTheme.BrushCrimson,
                graphContent,
                zoomControls,
                0, 0, 1360, 260, 460, 165, 11);

            // Card 2: Process Lineage & Executable Identity
            UIElement lineageContent = BuildLineageCardBody();
            CreateMovableCard(
                "card_lineage",
                "PROCESS LINEAGE & EXECUTABLE IDENTITY",
                WidgetTheme.BrushAmber,
                lineageContent,
                null,
                0, 268, 675, 134, 350, 110, 12);

            // Card 3: Installation Provenance, Service & Web Attribution
            UIElement provContent = BuildProvenanceCardBody();
            CreateMovableCard(
                "card_provenance",
                "INSTALL PROVENANCE, SERVICE & WEBSITE ATTRIBUTION",
                WidgetTheme.BrushCyan,
                provContent,
                null,
                685, 268, 675, 134, 350, 110, 13);

            // Card 4: Matched Registry Locations
            UIElement regContent = BuildRegistryCardBody();
            CreateMovableCard(
                "card_registry",
                "REGISTRY PERSISTENCE & UNINSTALL",
                WidgetTheme.BrushEmerald,
                regContent,
                null,
                0, 410, 410, 134, 300, 104, 14);

            // Card 5: Process & Executable Run History (Zero Empty Columns)
            UIElement histContent = BuildHistoryCardBody();
            CreateMovableCard(
                "card_history",
                "PROCESS & EXECUTABLE RUN HISTORY",
                WidgetTheme.BrushGentleOrange,
                histContent,
                null,
                418, 410, 410, 134, 300, 104, 15);

            // Card 6: Browser URL History, Ad ID & Page Frame Attribution Log
            UIElement urlHistContent = BuildBrowserUrlHistoryCardBody();
            CreateMovableCard(
                "card_browser_urls",
                "BROWSER URL HISTORY, AD ID & PAGE FRAME LOG",
                WidgetTheme.BrushCyan,
                urlHistContent,
                null,
                836, 410, 524, 134, 320, 104, 16);

            _workspaceScroll.Content = _workspaceCanvas;
            SetRow(_workspaceScroll, 1);
            Children.Add(_workspaceScroll);
        }

        private StackPanel BuildGraphZoomHeaderControls()
        {
            StackPanel sp = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 6, 0) };

            Button zoomOutBtn = WidgetTheme.MakeTacticalButton("−", WidgetTheme.BrushCyan, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 0, 7, 1));
            zoomOutBtn.MinHeight = 20;
            zoomOutBtn.Margin = new Thickness(0, 0, 3, 0);
            zoomOutBtn.ToolTip = "Decrease chart size (Zoom Out)";
            zoomOutBtn.Click += delegate { AdjustGraphZoom(_zoomFactor - 0.14); };

            _zoomReadoutBtn = WidgetTheme.MakeTacticalButton("100%", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushInputBg, WidgetTheme.BrushBorder, new Thickness(6, 0, 6, 1));
            _zoomReadoutBtn.MinHeight = 20;
            _zoomReadoutBtn.Margin = new Thickness(0, 0, 3, 0);
            _zoomReadoutBtn.ToolTip = "Reset chart zoom to 100%";
            _zoomReadoutBtn.Click += delegate { AdjustGraphZoom(1.0); };

            Button zoomInBtn = WidgetTheme.MakeTacticalButton("+", WidgetTheme.BrushCyan, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 0, 7, 1));
            zoomInBtn.MinHeight = 20;
            zoomInBtn.Margin = new Thickness(0, 0, 4, 0);
            zoomInBtn.ToolTip = "Increase chart size (Zoom In)";
            zoomInBtn.Click += delegate { AdjustGraphZoom(_zoomFactor + 0.14); };

            Button fitBtn = WidgetTheme.MakeTacticalButton("Fit", WidgetTheme.BrushEmerald, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(6, 0, 6, 1));
            fitBtn.MinHeight = 20;
            fitBtn.Margin = new Thickness(0, 0, 4, 0);
            fitBtn.ToolTip = "Compact spacing between endpoints & resize flow chart so 100% of visible data fits inside the card";
            fitBtn.Click += delegate { CompactAndFitGraphToViewport(); };

            Button savePhotoBtn = WidgetTheme.MakeTacticalButton("Save Photo", WidgetTheme.BrushAmber, WidgetTheme.BrushAmberDim, WidgetTheme.BrushAmber, new Thickness(8, 0, 8, 1));
            savePhotoBtn.MinHeight = 20;
            savePhotoBtn.ToolTip = "Screenshot / save the currently displayed Flow Graph as a photo (collapsed legs are hidden)";
            savePhotoBtn.Click += delegate { SaveDisplayedFlowGraphPhotoInteractive(); };

            sp.Children.Add(zoomOutBtn);
            sp.Children.Add(_zoomReadoutBtn);
            sp.Children.Add(zoomInBtn);
            sp.Children.Add(fitBtn);
            sp.Children.Add(savePhotoBtn);
            return sp;
        }

        private void AdjustGraphZoom(double nextZoom)
        {
            _zoomFactor = WidgetTheme.ClampSafe(Math.Round(nextZoom, 2), 0.20, 2.50);
            if (_graphScale != null)
            {
                _graphScale.ScaleX = _zoomFactor;
                _graphScale.ScaleY = _zoomFactor;
            }
            if (_zoomReadoutBtn != null)
            {
                int pct = (int)Math.Round(_zoomFactor * 100.0);
                Button fresh = WidgetTheme.MakeTacticalButton(pct + "%", _zoomReadoutBtn.Foreground, _zoomReadoutBtn.Background, _zoomReadoutBtn.BorderBrush, _zoomReadoutBtn.Padding);
                _zoomReadoutBtn.Template = fresh.Template;
            }
            EnsureGraphSurfaceSpansFullViewport();
        }

        private void EnsureGraphSurfaceSpansFullViewport()
        {
            if (_graphSurface == null) return;
            _graphSurface.Margin = new Thickness(0);

            double maxRight = Math.Max(320.0, _graphContentWidth);
            double maxBottom = Math.Max(120.0, _graphContentHeight);
            foreach (KeyValuePair<string, Rect> kv in _liveNodeRects)
            {
                if (IsNodeHiddenByCollapse(kv.Key)) continue;
                if (kv.Value.Right + 14.0 > maxRight) maxRight = kv.Value.Right + 14.0;
                if (kv.Value.Bottom + 12.0 > maxBottom) maxBottom = kv.Value.Bottom + 12.0;
            }

            Size vp = GetGraphCardCleanViewport();
            double minLogicalW = Math.Floor(Math.Max(340.0, (vp.Width - 16.0) / Math.Max(0.20, _zoomFactor)));
            double minLogicalH = Math.Floor(Math.Max(110.0, (vp.Height - 16.0) / Math.Max(0.20, _zoomFactor)));

            double finalW = Math.Max(minLogicalW, Math.Ceiling(maxRight));
            double finalH = Math.Max(minLogicalH, Math.Ceiling(maxBottom));

            _graphSurface.Width = finalW;
            _graphSurface.Height = finalH;
            if (_nodeLayer != null)
            {
                _nodeLayer.Width = finalW;
                _nodeLayer.Height = finalH;
            }
            if (_edgeLayer != null)
            {
                _edgeLayer.Width = finalW;
                _edgeLayer.Height = finalH;
            }
        }

        private Size GetGraphCardCleanViewport()
        {
            CardInstance gCard;
            if (_cardMap.TryGetValue("card_graph", out gCard) && gCard.Outer != null)
            {
                double cardW = gCard.Outer.ActualWidth > 100 ? gCard.Outer.ActualWidth : gCard.Width;
                double cardH = gCard.Outer.ActualHeight > 80 ? gCard.Outer.ActualHeight : gCard.Height;
                return new Size(
                    Math.Max(340.0, cardW - 18.0),
                    Math.Max(110.0, cardH - 68.0));
            }
            if (_graphScroll != null)
            {
                _graphScroll.UpdateLayout();
                return new Size(
                    Math.Max(340.0, _graphScroll.ActualWidth - 10.0),
                    Math.Max(110.0, _graphScroll.ActualHeight - 10.0));
            }
            return new Size(1000.0, 200.0);
        }

        public void CompactAndFitGraphToViewport()
        {
            if (_currentReport == null || _currentReport.GraphNodes == null || _currentReport.GraphNodes.Count == 0)
            {
                FitGraphToCardViewport();
                return;
            }

            Size vp = GetGraphCardCleanViewport();
            double targetLogicalW = Math.Max(980.0, vp.Width * 1.25);
            ApplyGraphNodeLayout(_currentReport, true, targetLogicalW, vp.Width);
            FitGraphToCardViewport();
        }

        private void FitGraphToCardViewport()
        {
            if (_graphScroll == null || _graphSurface == null)
                return;

            Size vp = GetGraphCardCleanViewport();
            double contentW = Math.Max(200.0, _graphContentWidth);
            double contentH = Math.Max(100.0, _graphContentHeight);

            double sx = (vp.Width - 16.0) / contentW;
            double sy = (vp.Height - 16.0) / contentH;
            double best = WidgetTheme.ClampSafe(Math.Min(sx, sy), 0.22, 1.25);

            // Compute full logical canvas size covering 100% of the visible graph area (zero left/right invisible walls!)
            double fullLogicalW = Math.Max(contentW, Math.Floor((vp.Width - 16.0) / best));

            // Center visible nodes directly in Canvas X coordinates (NEVER via Margin, so left & right space remain 100% draggable!)
            if (_liveNodeRects.Count > 0)
            {
                double minX = double.MaxValue;
                double maxX = 0.0;
                int visibleCount = 0;
                foreach (KeyValuePair<string, Rect> kv in _liveNodeRects)
                {
                    if (IsNodeHiddenByCollapse(kv.Key)) continue;
                    visibleCount++;
                    if (kv.Value.Left < minX) minX = kv.Value.Left;
                    if (kv.Value.Right > maxX) maxX = kv.Value.Right;
                }
                if (visibleCount > 0)
                {
                    double spanW = Math.Max(10.0, maxX - minX);
                    double desiredLeft = Math.Max(10.0, Math.Floor((fullLogicalW - spanW) * 0.5));
                    double deltaX = desiredLeft - minX;
                    if (Math.Abs(deltaX) >= 2.0)
                    {
                        List<string> ids = new List<string>(_liveNodeRects.Keys);
                        for (int i = 0; i < ids.Count; i++)
                        {
                            Rect r = _liveNodeRects[ids[i]];
                            SetGraphNodePosition(ids[i], new Rect(Math.Max(6.0, Math.Round(r.Left + deltaX)), r.Top, r.Width, r.Height));
                        }
                        if (_currentReport != null)
                        {
                            RedrawGraphEdges(_currentReport);
                        }
                    }
                }
            }

            AdjustGraphZoom(best);
            _graphScroll.ScrollToHorizontalOffset(0);
            _graphScroll.ScrollToVerticalOffset(0);
        }

        private UIElement BuildFlowGraphCardBody()
        {
            Grid host = new Grid { Background = WidgetTheme.BrushInputBg };
            host.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            host.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            _graphScale = new ScaleTransform(1.0, 1.0);
            _edgeLayer = new Canvas { IsHitTestVisible = false };
            _nodeLayer = new Canvas();
            Panel.SetZIndex(_edgeLayer, 0);
            Panel.SetZIndex(_nodeLayer, 10);

            _graphSurface = new Canvas
            {
                Width = 1080,
                Height = 210,
                Background = Brushes.Transparent,
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Top,
                LayoutTransform = _graphScale
            };
            _graphSurface.Children.Add(_edgeLayer);
            _graphSurface.Children.Add(_nodeLayer);

            _graphScroll = new ScrollViewer
            {
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                Background = Brushes.Transparent,
                Padding = new Thickness(4),
                Content = _graphSurface
            };

            // Mouse-wheel zoom (+ / −) & click-drag panning on empty graph background
            _graphScroll.PreviewMouseWheel += delegate(object s, MouseWheelEventArgs e)
            {
                if ((Keyboard.Modifiers & ModifierKeys.Control) != 0 || _graphScroll.ComputedVerticalScrollBarVisibility != Visibility.Visible)
                {
                    e.Handled = true;
                    AdjustGraphZoom(_zoomFactor + (e.Delta > 0 ? 0.12 : -0.12));
                }
            };
            _graphScroll.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (e.OriginalSource == _graphSurface || e.OriginalSource == _nodeLayer || e.OriginalSource == _graphScroll)
                {
                    _isPanningGraph = true;
                    _panStartMouse = e.GetPosition(_graphScroll);
                    _panStartHOff = _graphScroll.HorizontalOffset;
                    _panStartVOff = _graphScroll.VerticalOffset;
                    _graphScroll.CaptureMouse();
                    _graphScroll.Cursor = Cursors.Hand;
                }
            };
            _graphScroll.MouseMove += delegate(object s, MouseEventArgs e)
            {
                if (!_isPanningGraph) return;
                Point cur = e.GetPosition(_graphScroll);
                _graphScroll.ScrollToHorizontalOffset(_panStartHOff - (cur.X - _panStartMouse.X));
                _graphScroll.ScrollToVerticalOffset(_panStartVOff - (cur.Y - _panStartMouse.Y));
            };
            _graphScroll.MouseLeftButtonUp += delegate
            {
                if (_isPanningGraph)
                {
                    _isPanningGraph = false;
                    _graphScroll.ReleaseMouseCapture();
                    _graphScroll.Cursor = Cursors.Arrow;
                }
            };

            SetRow(_graphScroll, 0);
            host.Children.Add(_graphScroll);

            Border legendStrip = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(10, 3, 10, 3)
            };
            Grid legGrid = new Grid();
            legGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            legGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            StackPanel dots = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            dots.Children.Add(MakeLegendSwatch(Color.FromRgb(217, 119, 6), "Source / Parent"));
            dots.Children.Add(MakeLegendSwatch(Color.FromRgb(225, 29, 72), "Investigated Process"));
            dots.Children.Add(MakeLegendSwatch(Color.FromRgb(16, 185, 129), "Website Visited"));
            dots.Children.Add(MakeLegendSwatch(Color.FromRgb(234, 179, 8), "Ad / Iframe"));
            dots.Children.Add(MakeLegendSwatch(Color.FromRgb(139, 92, 246), "Registry"));
            dots.Children.Add(MakeLegendSwatch(Color.FromRgb(234, 88, 12), "Child Binary"));
            dots.Children.Add(MakeLegendSwatch(Color.FromRgb(56, 189, 248), "Endpoint / Blocked"));
            SetColumn(dots, 0);
            legGrid.Children.Add(dots);

            _graphSubtitleBadge = WidgetTheme.MakeSingleLineText(
                "Click card for details · [−] collapses leg (Right-click parent to expand) · Drag edges to resize · Save Photo",
                10.0, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
            _graphSubtitleBadge.HorizontalAlignment = HorizontalAlignment.Right;
            SetColumn(_graphSubtitleBadge, 1);
            legGrid.Children.Add(_graphSubtitleBadge);

            legendStrip.Child = legGrid;
            SetRow(legendStrip, 1);
            host.Children.Add(legendStrip);

            RenderPlaceholderGraph();
            return host;
        }

        private static StackPanel MakeLegendSwatch(Color c, string label)
        {
            StackPanel sp = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 11, 0), VerticalAlignment = VerticalAlignment.Center };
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
            sp.Children.Add(WidgetTheme.MakeSingleLineText(label, 9.9, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi));
            return sp;
        }

        private UIElement BuildLineageCardBody()
        {
            ScrollViewer sv = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Padding = new Thickness(10, 6, 10, 6)
            };
            StackPanel sp = new StackPanel();

            Grid topIds = new Grid { Margin = new Thickness(0, 0, 0, 4) };
            topIds.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.2, GridUnitType.Star) });
            topIds.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.8, GridUnitType.Star) });
            topIds.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.1, GridUnitType.Star) });

            _fValProcessName = AddMetricCell(topIds, 0, "Process Name:", "—", WidgetTheme.BrushTextPrimary);
            _fValPid = AddMetricCell(topIds, 1, "Process ID (PID):", "—", WidgetTheme.BrushCyan);
            _fValPpid = AddMetricCell(topIds, 2, "Parent PID (PPID):", "—", WidgetTheme.BrushEmerald);
            sp.Children.Add(topIds);

            _fValExePath = AddKeyValRow(sp, "Executable Path:", "—", WidgetTheme.BrushTextPrimary, false);
            _fValCmdLine = AddKeyValRow(sp, "Command Executed:", "—", WidgetTheme.BrushTextSecondary, false);
            _fValSigHash = AddKeyValRow(sp, "Signature & SHA-256:", "—", WidgetTheme.BrushCyan, false);

            sv.Content = sp;
            return sv;
        }

        private UIElement BuildProvenanceCardBody()
        {
            ScrollViewer sv = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Padding = new Thickness(10, 6, 10, 6)
            };
            StackPanel sp = new StackPanel();

            Grid topInst = new Grid { Margin = new Thickness(0, 0, 0, 4) };
            topInst.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            topInst.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            topInst.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.15, GridUnitType.Star) });

            _fValInstallDate = AddMetricCell(topInst, 0, "Installed Date:", "—", WidgetTheme.BrushEmerald);
            _fValInstallTime = AddMetricCell(topInst, 1, "Installed Time:", "—", WidgetTheme.BrushEmerald);
            _fValLastRun = AddMetricCell(topInst, 2, "Last Executed:", "—", WidgetTheme.BrushCyan);
            sp.Children.Add(topInst);

            _fValInstallAccount = AddKeyValRow(sp, "Installed By Account:", "—", WidgetTheme.BrushTextPrimary, false);
            _fValRunCount = AddKeyValRow(sp, "Execution Count:", "—", WidgetTheme.BrushAmber, false);
            _fValService = AddKeyValRow(sp, "Service / App Role:", "—", WidgetTheme.BrushCyan, false);
            _fValWebSummary = AddKeyValRow(sp, "Website & Trigger:", "—", WidgetTheme.BrushEmerald, false);
            _fValAdId = AddKeyValRow(sp, "Ad & Creative ID:", "—", WidgetTheme.BrushAmber, false);
            _fValPageFrame = AddKeyValRow(sp, "Page Frame / Iframe:", "—", WidgetTheme.BrushCyan, false);
            _fValServiceDesc = AddKeyValRow(sp, "Details:", "—", WidgetTheme.BrushTextSecondary, true);

            sv.Content = sp;
            return sv;
        }

        private UIElement BuildBrowserUrlHistoryCardBody()
        {
            _browserUrlGrid = new DataGrid { BorderThickness = new Thickness(0) };
            StyleSortableGrid(_browserUrlGrid);
            _browserUrlGrid.Columns.Add(WidgetTheme.MakeAutoCol("Visit Time", "VisitTimeLocal", true, 126, 160));
            _browserUrlGrid.Columns.Add(WidgetTheme.MakeAutoCol("Status", "StatusBadge", true, 96, 138));
            _browserUrlGrid.Columns.Add(WidgetTheme.MakeAutoCol("Website / URL Accessed", "Url", true, 175, 340));
            _browserUrlGrid.Columns.Add(WidgetTheme.MakeAutoCol("Ad & Ad ID", "AdAndIdSummary", true, 150, 320));
            _browserUrlGrid.Columns.Add(WidgetTheme.MakeAutoCol("Page Frame / Iframe", "PageFrameSummary", true, 155, 340));
            _browserUrlGrid.Columns.Add(WidgetTheme.MakeStarCol("Triggered Endpoint", "CorrelatedEndpoint", true, 145));
            return _browserUrlGrid;
        }

        private UIElement BuildRegistryCardBody()
        {
            _registryGrid = new DataGrid { BorderThickness = new Thickness(0) };
            StyleSortableGrid(_registryGrid);
            _registryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Category", "Category", false, 88, 145));
            _registryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Registry Key Path", "RegistryPath", true, 175, 360));
            _registryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Value", "ValueName", true, 75, 145));
            _registryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Modified", "LastModifiedLocal", true, 122, 155));
            _registryGrid.Columns.Add(WidgetTheme.MakeStarCol("Data / Target", "ValueData", true, 150));
            return _registryGrid;
        }

        private UIElement BuildHistoryCardBody()
        {
            _historyGrid = new DataGrid { BorderThickness = new Thickness(0) };
            StyleSortableGrid(_historyGrid);
            _historyGrid.Columns.Add(WidgetTheme.MakeAutoCol("Execution / Event Time", "TimestampLocal", true, 138, 175));
            _historyGrid.Columns.Add(WidgetTheme.MakeAutoCol("Artifact Source", "Source", false, 120, 175));
            _historyGrid.Columns.Add(WidgetTheme.MakeStarCol("Execution / Session Detail", "Detail", true, 200));
            return _historyGrid;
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

        // =========================================================================
        // MOVABLE, EXPANDABLE, MAGNETIC SNAP-IN-PLACE CARDS
        // =========================================================================
        private void CreateMovableCard(
            string cardId,
            string title,
            Brush accent,
            UIElement bodyContent,
            UIElement extraHeaderControls,
            double defaultX,
            double defaultY,
            double defaultW,
            double defaultH,
            double minW,
            double minH,
            int defaultZ)
        {
            CardInstance inst = new CardInstance
            {
                Id = cardId,
                X = defaultX,
                Y = defaultY,
                Width = defaultW,
                Height = defaultH,
                MinW = minW,
                MinH = minH,
                ZIndex = defaultZ
            };

            Border outer = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(7),
                Width = defaultW,
                Height = defaultH,
                ClipToBounds = true
            };
            outer.PreviewMouseDown += delegate { BringCardToFront(inst, false); };

            Grid cardGrid = new Grid();
            cardGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            cardGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Border hdrBorder = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = accent,
                BorderThickness = new Thickness(3, 0, 0, 1),
                Padding = new Thickness(8, 4, 6, 4),
                MinHeight = 28
            };

            Grid hdrGrid = new Grid();
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            Grid dragTitleHost = new Grid();
            StackPanel titleStack = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            titleStack.Children.Add(WidgetTheme.MakeSingleLineText("⠿  ", 11.5, FontWeights.Bold, accent, WidgetTheme.FontMono));
            titleStack.Children.Add(WidgetTheme.MakeSingleLineText(title, 10.5, FontWeights.Bold, accent, WidgetTheme.FontMono));
            dragTitleHost.Children.Add(titleStack);

            double rawDragX = 0;
            double rawDragY = 0;

            Thumb moveThumb = new Thumb
            {
                Opacity = 0.01,
                Background = Brushes.Transparent,
                Cursor = Cursors.SizeAll,
                ToolTip = "Drag to move — edges snap magnetically to neighboring cards & workspace borders"
            };
            moveThumb.DragStarted += delegate
            {
                if (_maximizedCardId == inst.Id) return;
                BringCardToFront(inst, false);
                rawDragX = inst.X;
                rawDragY = inst.Y;
                inst.LockBadge.Text = "🧲 Snapping";
                inst.LockBadge.Foreground = WidgetTheme.BrushCyan;
                outer.BorderBrush = accent;
            };
            moveThumb.DragDelta += delegate(object s, DragDeltaEventArgs e)
            {
                if (_maximizedCardId == inst.Id) return;
                rawDragX = Math.Max(0, rawDragX + e.HorizontalChange);
                rawDragY = Math.Max(0, rawDragY + e.VerticalChange);

                double snappedX, snappedY;
                double? guideX, guideY;
                ComputeMagneticMoveSnap(inst, rawDragX, rawDragY, out snappedX, out snappedY, out guideX, out guideY);

                inst.X = snappedX;
                inst.Y = snappedY;
                Canvas.SetLeft(outer, inst.X);
                Canvas.SetTop(outer, inst.Y);
                ShowSnapGuides(guideX, guideY);
                UpdateWorkspaceBounds();
            };
            moveThumb.DragCompleted += delegate
            {
                if (_maximizedCardId == inst.Id) return;
                HideSnapGuides();
                inst.LockBadge.Text = "🔒 Locked";
                inst.LockBadge.Foreground = WidgetTheme.BrushTextMuted;
                outer.BorderBrush = WidgetTheme.BrushBorderBright;
                UpdateWorkspaceBounds();
                PersistCardLayout();
            };
            dragTitleHost.Children.Add(moveThumb);
            SetColumn(dragTitleHost, 0);
            hdrGrid.Children.Add(dragTitleHost);

            if (extraHeaderControls != null)
            {
                SetColumn(extraHeaderControls, 1);
                hdrGrid.Children.Add(extraHeaderControls);
            }

            TextBlock lockBadge = WidgetTheme.MakeSingleLineText("🔒 Locked", 9.6, FontWeights.SemiBold, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            lockBadge.Margin = new Thickness(4, 0, 6, 0);
            SetColumn(lockBadge, 2);
            hdrGrid.Children.Add(lockBadge);
            inst.LockBadge = lockBadge;

            Button expandBtn = WidgetTheme.MakeTacticalButton("⤢", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(6, 1, 6, 1));
            expandBtn.MinHeight = 20;
            expandBtn.ToolTip = "Expand card full-workspace / Restore locked position";
            expandBtn.Click += delegate { ToggleMaximizeCard(inst); };
            SetColumn(expandBtn, 3);
            hdrGrid.Children.Add(expandBtn);
            inst.ExpandToggleBtn = expandBtn;

            hdrBorder.Child = hdrGrid;
            SetRow(hdrBorder, 0);
            cardGrid.Children.Add(hdrBorder);

            Grid bodyHost = new Grid();
            bodyHost.Children.Add(bodyContent);

            Thumb rightResize = new Thumb
            {
                Width = 6,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Stretch,
                Opacity = 0.01,
                Background = Brushes.Transparent,
                Cursor = Cursors.SizeWE
            };
            WireResizeThumb(inst, accent, rightResize, true, false);
            bodyHost.Children.Add(rightResize);

            Thumb bottomResize = new Thumb
            {
                Height = 6,
                HorizontalAlignment = HorizontalAlignment.Stretch,
                VerticalAlignment = VerticalAlignment.Bottom,
                Opacity = 0.01,
                Background = Brushes.Transparent,
                Cursor = Cursors.SizeNS
            };
            WireResizeThumb(inst, accent, bottomResize, false, true);
            bodyHost.Children.Add(bottomResize);

            Grid cornerVisual = new Grid
            {
                Width = 16,
                Height = 16,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Bottom
            };
            TextBlock cornerGlyph = WidgetTheme.MakeSingleLineText("◢", 10.5, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
            cornerGlyph.HorizontalAlignment = HorizontalAlignment.Right;
            cornerGlyph.VerticalAlignment = VerticalAlignment.Bottom;
            cornerGlyph.Margin = new Thickness(0, 0, 2, 1);
            cornerVisual.Children.Add(cornerGlyph);

            Thumb cornerResize = new Thumb
            {
                Opacity = 0.01,
                Background = Brushes.Transparent,
                Cursor = Cursors.SizeNWSE,
                ToolTip = "Drag corner to expand or resize — snaps magnetically to neighboring card edges"
            };
            WireResizeThumb(inst, accent, cornerResize, true, true);
            cornerVisual.Children.Add(cornerResize);
            bodyHost.Children.Add(cornerVisual);

            SetRow(bodyHost, 1);
            cardGrid.Children.Add(bodyHost);

            outer.Child = cardGrid;
            inst.Outer = outer;

            Canvas.SetLeft(outer, inst.X);
            Canvas.SetTop(outer, inst.Y);
            Panel.SetZIndex(outer, inst.ZIndex);

            _cards.Add(inst);
            _cardMap[cardId] = inst;
            _workspaceCanvas.Children.Add(outer);
        }

        private void WireResizeThumb(CardInstance inst, Brush accent, Thumb thumb, bool resizeW, bool resizeH)
        {
            double rawW = 0;
            double rawH = 0;

            thumb.DragStarted += delegate
            {
                if (_maximizedCardId == inst.Id) return;
                BringCardToFront(inst, false);
                rawW = inst.Width;
                rawH = inst.Height;
                inst.LockBadge.Text = "🧲 Sizing";
                inst.LockBadge.Foreground = WidgetTheme.BrushCyan;
                inst.Outer.BorderBrush = accent;
            };
            thumb.DragDelta += delegate(object s, DragDeltaEventArgs e)
            {
                if (_maximizedCardId == inst.Id) return;
                double? guideX = null;
                double? guideY = null;

                if (resizeW)
                {
                    rawW = WidgetTheme.ClampSafe(rawW + e.HorizontalChange, inst.MinW, 3400);
                    double snappedRight = SnapEdgeCoordinateX(inst, inst.X + rawW, out guideX);
                    inst.Width = WidgetTheme.ClampSafe(snappedRight - inst.X, inst.MinW, 3400);
                    inst.Outer.Width = inst.Width;
                }
                if (resizeH)
                {
                    rawH = WidgetTheme.ClampSafe(rawH + e.VerticalChange, inst.MinH, 2400);
                    double snappedBottom = SnapEdgeCoordinateY(inst, inst.Y + rawH, out guideY);
                    inst.Height = WidgetTheme.ClampSafe(snappedBottom - inst.Y, inst.MinH, 2400);
                    inst.Outer.Height = inst.Height;
                }

                ShowSnapGuides(guideX, guideY);
                UpdateWorkspaceBounds();
            };
            thumb.DragCompleted += delegate
            {
                if (_maximizedCardId == inst.Id) return;
                HideSnapGuides();
                inst.LockBadge.Text = "🔒 Locked";
                inst.LockBadge.Foreground = WidgetTheme.BrushTextMuted;
                inst.Outer.BorderBrush = WidgetTheme.BrushBorderBright;
                UpdateWorkspaceBounds();
                PersistCardLayout();
                if (inst.Id == "card_graph") FitGraphToCardViewport();
            };
        }

        private void ComputeMagneticMoveSnap(
            CardInstance moving,
            double rawX,
            double rawY,
            out double snappedX,
            out double snappedY,
            out double? guideX,
            out double? guideY)
        {
            snappedX = rawX;
            snappedY = rawY;
            guideX = null;
            guideY = null;

            double bestDx = SnapThresholdPx + 1.0;
            double bestDy = SnapThresholdPx + 1.0;

            double vw = Math.Max(400, _workspaceScroll.ActualWidth - 2);
            double vh = Math.Max(300, _workspaceScroll.ActualHeight - 2);

            // Snap to outer workspace borders (0 and right/bottom edge)
            TrySnapDelta(rawX, 0, ref bestDx, ref snappedX, ref guideX, 0);
            if (vw > moving.Width)
            {
                TrySnapDelta(rawX, vw - moving.Width, ref bestDx, ref snappedX, ref guideX, vw);
            }
            TrySnapDelta(rawY, 0, ref bestDy, ref snappedY, ref guideY, 0);
            if (vh > moving.Height)
            {
                TrySnapDelta(rawY, vh - moving.Height, ref bestDy, ref snappedY, ref guideY, vh);
            }

            // Snap magnetically to every other card's edges & standard 8px gap
            for (int i = 0; i < _cards.Count; i++)
            {
                CardInstance other = _cards[i];
                if (other == moving || other.Outer.Visibility != Visibility.Visible) continue;

                // X alignments: Left-to-Left, Right-to-Right, Left-to-Right+Gap, Right-to-Left-Gap, Flush
                TrySnapDelta(rawX, other.X, ref bestDx, ref snappedX, ref guideX, other.X);
                TrySnapDelta(rawX, (other.X + other.Width) - moving.Width, ref bestDx, ref snappedX, ref guideX, other.X + other.Width);
                TrySnapDelta(rawX, other.X + other.Width + CardGapPx, ref bestDx, ref snappedX, ref guideX, other.X + other.Width + (CardGapPx * 0.5));
                TrySnapDelta(rawX, other.X - moving.Width - CardGapPx, ref bestDx, ref snappedX, ref guideX, other.X - (CardGapPx * 0.5));
                TrySnapDelta(rawX, other.X + other.Width, ref bestDx, ref snappedX, ref guideX, other.X + other.Width);
                TrySnapDelta(rawX, other.X - moving.Width, ref bestDx, ref snappedX, ref guideX, other.X);

                // Y alignments: Top-to-Top, Bottom-to-Bottom, Top-to-Bottom+Gap, Bottom-to-Top-Gap, Flush
                TrySnapDelta(rawY, other.Y, ref bestDy, ref snappedY, ref guideY, other.Y);
                TrySnapDelta(rawY, (other.Y + other.Height) - moving.Height, ref bestDy, ref snappedY, ref guideY, other.Y + other.Height);
                TrySnapDelta(rawY, other.Y + other.Height + CardGapPx, ref bestDy, ref snappedY, ref guideY, other.Y + other.Height + (CardGapPx * 0.5));
                TrySnapDelta(rawY, other.Y - moving.Height - CardGapPx, ref bestDy, ref snappedY, ref guideY, other.Y - (CardGapPx * 0.5));
                TrySnapDelta(rawY, other.Y + other.Height, ref bestDy, ref snappedY, ref guideY, other.Y + other.Height);
                TrySnapDelta(rawY, other.Y - moving.Height, ref bestDy, ref snappedY, ref guideY, other.Y);
            }

            snappedX = Math.Max(0, Math.Round(snappedX));
            snappedY = Math.Max(0, Math.Round(snappedY));
        }

        private double SnapEdgeCoordinateX(CardInstance resizing, double rawRight, out double? guideX)
        {
            double snapped = rawRight;
            guideX = null;
            double best = SnapThresholdPx + 1.0;
            double vw = Math.Max(400, _workspaceScroll.ActualWidth - 2);

            TrySnapDelta(rawRight, vw, ref best, ref snapped, ref guideX, vw);
            for (int i = 0; i < _cards.Count; i++)
            {
                CardInstance other = _cards[i];
                if (other == resizing || other.Outer.Visibility != Visibility.Visible) continue;
                TrySnapDelta(rawRight, other.X + other.Width, ref best, ref snapped, ref guideX, other.X + other.Width);
                TrySnapDelta(rawRight, other.X - CardGapPx, ref best, ref snapped, ref guideX, other.X - (CardGapPx * 0.5));
                TrySnapDelta(rawRight, other.X, ref best, ref snapped, ref guideX, other.X);
            }
            return Math.Round(snapped);
        }

        private double SnapEdgeCoordinateY(CardInstance resizing, double rawBottom, out double? guideY)
        {
            double snapped = rawBottom;
            guideY = null;
            double best = SnapThresholdPx + 1.0;
            double vh = Math.Max(300, _workspaceScroll.ActualHeight - 2);

            TrySnapDelta(rawBottom, vh, ref best, ref snapped, ref guideY, vh);
            for (int i = 0; i < _cards.Count; i++)
            {
                CardInstance other = _cards[i];
                if (other == resizing || other.Outer.Visibility != Visibility.Visible) continue;
                TrySnapDelta(rawBottom, other.Y + other.Height, ref best, ref snapped, ref guideY, other.Y + other.Height);
                TrySnapDelta(rawBottom, other.Y - CardGapPx, ref best, ref snapped, ref guideY, other.Y - (CardGapPx * 0.5));
                TrySnapDelta(rawBottom, other.Y, ref best, ref snapped, ref guideY, other.Y);
            }
            return Math.Round(snapped);
        }

        private static void TrySnapDelta(double rawVal, double targetVal, ref double bestDelta, ref double outSnapped, ref double? outGuide, double guideCoord)
        {
            if (targetVal < 0) return;
            double d = Math.Abs(rawVal - targetVal);
            if (d <= SnapThresholdPx && d < bestDelta)
            {
                bestDelta = d;
                outSnapped = targetVal;
                outGuide = guideCoord;
            }
        }

        private void ShowSnapGuides(double? gx, double? gy)
        {
            double w = Math.Max(_workspaceCanvas.Width, _workspaceScroll.ActualWidth);
            double h = Math.Max(_workspaceCanvas.Height, _workspaceScroll.ActualHeight);

            if (gx.HasValue)
            {
                _snapGuideV.X1 = gx.Value;
                _snapGuideV.X2 = gx.Value;
                _snapGuideV.Y1 = 0;
                _snapGuideV.Y2 = h;
                _snapGuideV.Visibility = Visibility.Visible;
            }
            else
            {
                _snapGuideV.Visibility = Visibility.Collapsed;
            }

            if (gy.HasValue)
            {
                _snapGuideH.X1 = 0;
                _snapGuideH.X2 = w;
                _snapGuideH.Y1 = gy.Value;
                _snapGuideH.Y2 = gy.Value;
                _snapGuideH.Visibility = Visibility.Visible;
            }
            else
            {
                _snapGuideH.Visibility = Visibility.Collapsed;
            }
        }

        private void HideSnapGuides()
        {
            _snapGuideV.Visibility = Visibility.Collapsed;
            _snapGuideH.Visibility = Visibility.Collapsed;
        }

        private Size GetCleanWorkspaceViewportSize()
        {
            UpdateLayout();
            double topBarTotal = (_topBarBorder != null && _topBarBorder.ActualHeight > 0)
                ? (_topBarBorder.ActualHeight + 8.0)
                : 46.0;
            double cleanW = ActualWidth > 100 ? (ActualWidth - 4.0) : (_workspaceScroll.ActualWidth - 4.0);
            double cleanH = ActualHeight > 120 ? (ActualHeight - topBarTotal - 4.0) : (_workspaceScroll.ActualHeight - 4.0);
            return new Size(
                Math.Floor(Math.Max(780.0, cleanW)),
                Math.Floor(Math.Max(390.0, cleanH)));
        }

        public void AutoSizeAllCardsNow()
        {
            if (_maximizedCardId != null)
            {
                CardInstance prevMax;
                if (_cardMap.TryGetValue(_maximizedCardId, out prevMax))
                {
                    ToggleMaximizeCard(prevMax);
                }
            }
            _workspaceCanvas.Width = 10;
            _workspaceCanvas.Height = 10;
            _workspaceScroll.UpdateLayout();

            Size clean = GetCleanWorkspaceViewportSize();
            ApplyInitialProportionalLayout(clean.Width, clean.Height);
            PersistCardLayout();
            _workspaceScroll.UpdateLayout();
            CompactAndFitGraphToViewport();
            if (_setFooterNotice != null)
            {
                _setFooterNotice("Auto-sized & magnetically locked all 6 Forensics cards to fit the window.");
            }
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

        private void ToggleMaximizeCard(CardInstance inst)
        {
            if (_maximizedCardId == inst.Id)
            {
                _maximizedCardId = null;
                Button restoredBtn = WidgetTheme.MakeTacticalButton("⤢", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(6, 1, 6, 1));
                inst.ExpandToggleBtn.Template = restoredBtn.Template;
                for (int i = 0; i < _cards.Count; i++)
                {
                    CardInstance c = _cards[i];
                    c.Outer.Visibility = Visibility.Visible;
                    Canvas.SetLeft(c.Outer, c.X);
                    Canvas.SetTop(c.Outer, c.Y);
                    c.Outer.Width = c.Width;
                    c.Outer.Height = c.Height;
                    Panel.SetZIndex(c.Outer, c.ZIndex);
                }
                UpdateWorkspaceBounds();
            }
            else
            {
                _maximizedCardId = inst.Id;
                Button maxBtn = WidgetTheme.MakeTacticalButton("⤡", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(6, 1, 6, 1));
                inst.ExpandToggleBtn.Template = maxBtn.Template;
                double vw = WidgetTheme.ClampSafe(_workspaceScroll.ActualWidth - 2, 640, 3400);
                double vh = WidgetTheme.ClampSafe(_workspaceScroll.ActualHeight - 2, 360, 2400);
                for (int i = 0; i < _cards.Count; i++)
                {
                    CardInstance c = _cards[i];
                    if (c.Id == inst.Id)
                    {
                        c.Outer.Visibility = Visibility.Visible;
                        Canvas.SetLeft(c.Outer, 0);
                        Canvas.SetTop(c.Outer, 0);
                        c.Outer.Width = vw;
                        c.Outer.Height = vh;
                        Panel.SetZIndex(c.Outer, 999);
                    }
                    else
                    {
                        c.Outer.Visibility = Visibility.Collapsed;
                    }
                }
                _workspaceCanvas.Width = vw;
                _workspaceCanvas.Height = vh;
            }
            if (inst.Id == "card_graph")
            {
                Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(delegate { FitGraphToCardViewport(); }));
            }
        }

        private void BringCardToFront(CardInstance inst, bool save)
        {
            _topZCounter++;
            inst.ZIndex = _topZCounter;
            Panel.SetZIndex(inst.Outer, inst.ZIndex);
            if (save) PersistCardLayout();
        }

        private void LoadOrInitializeCardLayout()
        {
            List<ForensicCardPlacement> saved = ForensicsLayoutStore.Load(_customLayoutPath);
            if (saved != null && saved.Count > 0)
            {
                _hasLoadedSavedLayout = true;
                int maxZ = _topZCounter;
                for (int i = 0; i < saved.Count; i++)
                {
                    ForensicCardPlacement p = saved[i];
                    if (p == null || string.IsNullOrEmpty(p.CardId)) continue;
                    CardInstance inst;
                    if (_cardMap.TryGetValue(p.CardId, out inst))
                    {
                        inst.X = WidgetTheme.ClampSafe(p.X, 0, 3200);
                        inst.Y = WidgetTheme.ClampSafe(p.Y, 0, 2200);
                        inst.Width = WidgetTheme.ClampSafe(p.Width, inst.MinW, 3400);
                        inst.Height = WidgetTheme.ClampSafe(p.Height, inst.MinH, 2400);
                        inst.ZIndex = p.ZIndex > 0 ? p.ZIndex : inst.ZIndex;
                        if (inst.ZIndex > maxZ) maxZ = inst.ZIndex;

                        Canvas.SetLeft(inst.Outer, inst.X);
                        Canvas.SetTop(inst.Outer, inst.Y);
                        inst.Outer.Width = inst.Width;
                        inst.Outer.Height = inst.Height;
                        Panel.SetZIndex(inst.Outer, inst.ZIndex);
                    }
                }
                _topZCounter = maxZ + 1;
                UpdateWorkspaceBounds();
            }
        }

        private void OnWorkspaceHostSizeChanged(object sender, SizeChangedEventArgs e)
        {
            if (_maximizedCardId != null)
            {
                CardInstance maxInst;
                if (_cardMap.TryGetValue(_maximizedCardId, out maxInst))
                {
                    double vw = WidgetTheme.ClampSafe(_workspaceScroll.ActualWidth - 2, 640, 3400);
                    double vh = WidgetTheme.ClampSafe(_workspaceScroll.ActualHeight - 2, 360, 2400);
                    maxInst.Outer.Width = vw;
                    maxInst.Outer.Height = vh;
                    _workspaceCanvas.Width = vw;
                    _workspaceCanvas.Height = vh;
                }
                return;
            }
            EnsureInitialFitIfNeeded();
        }

        private void EnsureInitialFitIfNeeded()
        {
            if (!_hasLoadedSavedLayout && !_initialProportionalFitApplied && ActualWidth >= 700 && ActualHeight >= 300)
            {
                _initialProportionalFitApplied = true;
                _workspaceCanvas.Width = 10;
                _workspaceCanvas.Height = 10;
                _workspaceScroll.UpdateLayout();
                Size clean = GetCleanWorkspaceViewportSize();
                ApplyInitialProportionalLayout(clean.Width, clean.Height);
                PersistCardLayout();
                _workspaceScroll.UpdateLayout();
                CompactAndFitGraphToViewport();
            }
            else
            {
                UpdateWorkspaceBounds();
            }
        }

        private void ApplyInitialProportionalLayout(double availW, double availH)
        {
            double w = WidgetTheme.ClampSafe(Math.Floor(availW), 780, 3000);
            double h = WidgetTheme.ClampSafe(Math.Floor(availH), 390, 2000);
            double gap = CardGapPx;
            double halfW = Math.Floor((w - gap) / 2.0);

            double hGraph = Math.Floor(WidgetTheme.ClampSafe(h * 0.50, 185, 420));
            double rem = h - hGraph - (gap * 2);
            double hMid = Math.Floor(WidgetTheme.ClampSafe(rem * 0.50, 110, 230));
            double hBot = Math.Max(104, Math.Floor(rem - hMid));
            if (hGraph + hMid + hBot + (gap * 2) > h)
            {
                hGraph = Math.Max(165, Math.Floor(h - hMid - hBot - (gap * 2)));
            }

            double wBot1 = Math.Floor((w - (gap * 2)) * 0.29);
            double wBot2 = Math.Floor((w - (gap * 2)) * 0.29);
            double wBot3 = Math.Max(320, w - wBot1 - wBot2 - (gap * 2));
            if (wBot1 + wBot2 + wBot3 + (gap * 2) > w)
            {
                double shrink = (wBot1 + wBot2 + wBot3 + (gap * 2)) - w;
                wBot1 = Math.Max(240, wBot1 - Math.Ceiling(shrink * 0.5));
                wBot2 = Math.Max(240, w - wBot1 - wBot3 - (gap * 2));
            }

            SetCardRect("card_graph", 0, 0, w, hGraph);
            SetCardRect("card_lineage", 0, hGraph + gap, halfW, hMid);
            SetCardRect("card_provenance", halfW + gap, hGraph + gap, w - halfW - gap, hMid);
            SetCardRect("card_registry", 0, hGraph + hMid + (gap * 2), wBot1, hBot);
            SetCardRect("card_history", wBot1 + gap, hGraph + hMid + (gap * 2), wBot2, hBot);
            SetCardRect("card_browser_urls", wBot1 + wBot2 + (gap * 2), hGraph + hMid + (gap * 2), wBot3, hBot);
            UpdateWorkspaceBounds();
        }

        private void SetCardRect(string id, double x, double y, double w, double h)
        {
            CardInstance c;
            if (!_cardMap.TryGetValue(id, out c)) return;
            c.X = x;
            c.Y = y;
            c.Width = WidgetTheme.ClampSafe(w, c.MinW, 3400);
            c.Height = WidgetTheme.ClampSafe(h, c.MinH, 2400);
            Canvas.SetLeft(c.Outer, c.X);
            Canvas.SetTop(c.Outer, c.Y);
            c.Outer.Width = c.Width;
            c.Outer.Height = c.Height;
        }

        private void UpdateWorkspaceBounds()
        {
            double maxRight = 0;
            double maxBottom = 0;
            for (int i = 0; i < _cards.Count; i++)
            {
                CardInstance c = _cards[i];
                if (c.Outer.Visibility != Visibility.Visible) continue;
                if (c.X + c.Width > maxRight) maxRight = c.X + c.Width;
                if (c.Y + c.Height > maxBottom) maxBottom = c.Y + c.Height;
            }
            _workspaceCanvas.Width = Math.Max(400, maxRight);
            _workspaceCanvas.Height = Math.Max(260, maxBottom);
        }

        public void PersistCardLayout()
        {
            _hasLoadedSavedLayout = true;
            List<ForensicCardPlacement> list = new List<ForensicCardPlacement>(_cards.Count);
            for (int i = 0; i < _cards.Count; i++)
            {
                CardInstance c = _cards[i];
                list.Add(new ForensicCardPlacement
                {
                    CardId = c.Id,
                    X = c.X,
                    Y = c.Y,
                    Width = c.Width,
                    Height = c.Height,
                    ZIndex = c.ZIndex
                });
            }
            ForensicsLayoutStore.Save(list, _customLayoutPath);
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
                _customGraphNodeSizes.Clear();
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

            BindCardGrid(_registryGrid, rep.RegistryEntries ?? new List<ForensicRegistryEntry>());
            BindCardGrid(_historyGrid, rep.ExecutionHistory ?? new List<ForensicHistoryEntry>());
            BindCardGrid(_browserUrlGrid, rep.BrowserUrlHistory ?? new List<ForensicBrowserUrlEntry>());

            RenderTopDownFlowGraph(rep);
        }

        // =========================================================================
        // TOP-DOWN DRAGGABLE & COMPACT-FIT PROCESS, AD FRAME & ENDPOINT FLOW GRAPH
        // =========================================================================
        private void RenderPlaceholderGraph()
        {
            _edgeLayer.Children.Clear();
            _nodeLayer.Children.Clear();
            _liveNodeRects.Clear();
            _liveNodeBoxes.Clear();
            _liveNodeCallouts.Clear();
            _nodeFoldedBadgeBorders.Clear();
            _nodeFoldedBadgeTexts.Clear();
            _nodeParentMap.Clear();
            _nodeChildrenMap.Clear();
            _graphNodeLookup.Clear();
            _graphSurface.Width = 980;
            _graphSurface.Height = 160;
            TextBlock hint = new TextBlock
            {
                Text = "Select an Observed Process above (or click Investigate on Live Connections)\nto render the draggable Top-Down Source Process, Registry, Website, Ad Frame/ID & Endpoint Flow Chart.",
                Foreground = WidgetTheme.BrushTextMuted,
                FontFamily = WidgetTheme.FontUi,
                FontSize = 12.6,
                TextAlignment = TextAlignment.Center
            };
            Canvas.SetLeft(hint, 120);
            Canvas.SetTop(hint, 56);
            _nodeLayer.Children.Add(hint);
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
                SyncCollapsedGraphVisibility();

                ForensicGraphNode selfNode = _graphNodeLookup[nodeId];
                ForensicGraphNode parentNode;
                _graphNodeLookup.TryGetValue(parentId, out parentNode);
                int subCount = CountDescendantNodes(nodeId);
                if (_setFooterNotice != null)
                {
                    _setFooterNotice(string.Format(
                        "Collapsed \"{0}\"{1} into \"{2}\" — Right-click \"{2}\" to expand.",
                        selfNode != null ? selfNode.Title : nodeId,
                        subCount > 0 ? string.Format(" (+{0} sub-card{1})", subCount, subCount == 1 ? "" : "s") : "",
                        parentNode != null ? parentNode.Title : parentId));
                }
            }
            else
            {
                // Top-most root card with no previous card: fold all direct child chains into this root card so it stays visible to right-click!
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
                        // Already folded -> toggle expand all legs folded into root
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
                            "Collapsed downstream graph chains into \"{0}\" — Right-click \"{0}\" to expand.",
                            rootNode != null ? rootNode.Title : nodeId));
                    }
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

            EnsureGraphSurfaceSpansFullViewport();
            if (_currentReport != null)
            {
                RedrawGraphEdges(_currentReport);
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

            // Update folded-leg indicator badge on each visible parent card that holds collapsed child legs
            foreach (KeyValuePair<string, Border> kv in _nodeFoldedBadgeBorders)
            {
                string pid = kv.Key;
                Border badgeBd = kv.Value;
                TextBlock badgeTxt;
                if (!_nodeFoldedBadgeTexts.TryGetValue(pid, out badgeTxt)) continue;

                int foldedLegs = 0;
                int foldedTotalCards = 0;
                List<string> kids;
                if (_nodeChildrenMap.TryGetValue(pid, out kids))
                {
                    for (int i = 0; i < kids.Count; i++)
                    {
                        if (_collapsedNodeIds.Contains(kids[i]))
                        {
                            foldedLegs++;
                            foldedTotalCards += 1 + CountDescendantNodes(kids[i]);
                        }
                    }
                }

                if (foldedTotalCards > 0)
                {
                    badgeTxt.Text = string.Format("+{0} folded", foldedTotalCards);
                    badgeBd.ToolTip = string.Format(
                        "{0} collapsed leg{1} ({2} card{3}) folded here — Right-click this card to expand",
                        foldedLegs, foldedLegs == 1 ? "" : "s",
                        foldedTotalCards, foldedTotalCards == 1 ? "" : "s");
                    badgeBd.Visibility = Visibility.Visible;
                }
                else
                {
                    badgeBd.Visibility = Visibility.Collapsed;
                }
            }

            EnsureGraphSurfaceSpansFullViewport();
            if (_currentReport != null)
            {
                RedrawGraphEdges(_currentReport);
            }

            if (_graphSubtitleBadge != null && _currentReport != null && _currentReport.GraphNodes != null)
            {
                if (hiddenNodes > 0)
                {
                    _graphSubtitleBadge.Text = string.Format(
                        "{0}/{1} nodes shown ({2} hidden) · Right-click parent card to expand · Drag edges to resize · Save Photo",
                        visibleNodes, _currentReport.GraphNodes.Count, hiddenNodes);
                }
                else
                {
                    _graphSubtitleBadge.Text = string.Format(
                        "{0} nodes · [−] collapses leg (Right-click parent to expand) · Drag edges to resize · Save Photo",
                        _currentReport.GraphNodes.Count);
                }
            }
        }

        private void RenderTopDownFlowGraph(ProcessForensicReport rep)
        {
            _edgeLayer.Children.Clear();
            _nodeLayer.Children.Clear();
            _liveNodeRects.Clear();
            _liveNodeBoxes.Clear();
            _liveNodeCallouts.Clear();
            _nodeFoldedBadgeBorders.Clear();
            _nodeFoldedBadgeTexts.Clear();

            if (rep == null || rep.GraphNodes == null || rep.GraphNodes.Count == 0)
            {
                RenderPlaceholderGraph();
                return;
            }

            RebuildGraphHierarchyMaps(rep);

            // Build draggable, resizable, collapsible visual boxes
            for (int i = 0; i < rep.GraphNodes.Count; i++)
            {
                ForensicGraphNode n = rep.GraphNodes[i];
                if (n == null || string.IsNullOrEmpty(n.Id)) continue;
                Size sz;
                if (!_customGraphNodeSizes.TryGetValue(n.Id, out sz))
                {
                    sz = MeasureNodeBox(n);
                }
                Rect initRect = new Rect(0, 0, sz.Width, sz.Height);
                _liveNodeRects[n.Id] = initRect;
                DrawRichGraphNode(n, initRect);
            }

            Size vp = GetGraphCardCleanViewport();
            ApplyGraphNodeLayout(rep, true, Math.Max(980.0, vp.Width * 1.18), vp.Width);
            SyncCollapsedGraphVisibility();

            Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(delegate
            {
                CompactAndFitGraphToViewport();
            }));
        }

        private void ApplyGraphNodeLayout(
            ProcessForensicReport rep,
            bool compactSpacing,
            double maxPreferredRowWidth,
            double viewportWidth)
        {
            if (rep == null || rep.GraphNodes == null || rep.GraphNodes.Count == 0) return;

            double colGap = compactSpacing ? 14.0 : 34.0;
            double topRowGap = compactSpacing ? 104.0 : 116.0;
            double vGap = compactSpacing ? 32.0 : 44.0;
            double sideMargin = 12.0;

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

            // Build strict non-crossing parent -> children tree for Tier >= 2 so every causal branch
            // (e.g. Website -> Ad Frame -> BLOCKED endpoint vs separate active web session -> Endpoint)
            // stays strictly in its OWN vertical lane on the same side as its originating service/website!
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

            // Direct branch roots below the top spine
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

            // Order branch columns cleanly left-to-right:
            // 0 = Registry, 1 = Blocked/Ad Website chains, 2 = Active Website chains, 3 = Direct Endpoints, 4 = Child Binaries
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

            double layoutWidth = Math.Max(420.0, Math.Max(topSpineW, totalBranchesW) + (sideMargin * 2.0));

            // 1. Place Top Spine (Parent -> Investigated Process) centered at the top
            double curY = 17.0;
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

            // 2. Place each causal branch strictly inside its own disjoint vertical column (zero crossing lines!)
            double maxBottom = curY;
            if (branchRoots.Count > 0)
            {
                double colX = Math.Round((layoutWidth - totalBranchesW) * 0.5);
                for (int i = 0; i < branchRoots.Count; i++)
                {
                    ForensicGraphNode root = branchRoots[i];
                    double subW = subtreeWidths[root.Id];
                    double branchBot = PlaceSubtreeColumnRecursive(root, colX, curY, vGap, colGap, treeChildren, subtreeWidths);
                    if (branchBot > maxBottom) maxBottom = branchBot;
                    colX += subW + colGap;
                }
            }

            _graphContentWidth = Math.Ceiling(layoutWidth);
            _graphContentHeight = Math.Ceiling(Math.Max(140.0, maxBottom + 10.0));
            SyncCollapsedGraphVisibility();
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

        private void UpdateGraphSurfaceBoundsFromLiveNodes()
        {
            double maxRight = 320.0;
            double maxBottom = 120.0;
            foreach (KeyValuePair<string, Rect> kv in _liveNodeRects)
            {
                if (kv.Value.Right + 12.0 > maxRight) maxRight = kv.Value.Right + 12.0;
                if (kv.Value.Bottom + 10.0 > maxBottom) maxBottom = kv.Value.Bottom + 10.0;
            }
            _graphSurface.Width = Math.Ceiling(maxRight);
            _graphSurface.Height = Math.Ceiling(maxBottom);
        }

        private void RedrawGraphEdges(ProcessForensicReport rep)
        {
            _edgeLayer.Children.Clear();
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
                if (!_liveNodeRects.TryGetValue(edge.FromId, out fromR) || !_liveNodeRects.TryGetValue(edge.ToId, out toR))
                    continue;

                Brush stroke = netBrush;
                if (edge.IsBlocked) stroke = blkBrush;
                else if (edge.IsSpine) stroke = spineBrush;
                else if (edge.Label != null && edge.Label.IndexOf("AdIframe", StringComparison.OrdinalIgnoreCase) >= 0) stroke = adFrameBrush;
                else if (edge.Label != null && edge.Label.IndexOf("Website", StringComparison.OrdinalIgnoreCase) >= 0) stroke = webBrush;
                else if (edge.Label != null && edge.Label.IndexOf("Registry", StringComparison.OrdinalIgnoreCase) >= 0) stroke = regBrush;
                else if (edge.Label != null && edge.Label.IndexOf("Binary", StringComparison.OrdinalIgnoreCase) >= 0) stroke = childBrush;

                Point fromCenter = new Point(fromR.Left + (fromR.Width * 0.5), fromR.Top + (fromR.Height * 0.5));
                Point toCenter = new Point(toR.Left + (toR.Width * 0.5), toR.Top + (toR.Height * 0.5));

                // Horizontal connector when side-by-side (e.g. Parent -> Source Process or user dragged side-by-side!)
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
                        StrokeThickness = 2.2
                    };
                    _edgeLayer.Children.Add(hLine);
                    DrawArrowhead(hEnd, new Vector(goRight ? 1 : -1, 0), stroke);
                    if (!string.IsNullOrEmpty(edge.Label))
                    {
                        DrawEdgePillLabel(new Point((hStart.X + hEnd.X) * 0.5, ((hStart.Y + hEnd.Y) * 0.5) - 13), edge.Label, stroke);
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
                    StrokeThickness = edge.IsSpine || edge.IsBlocked ? 2.2 : 1.85
                };
                if (edge.IsDashed)
                {
                    curve.StrokeDashArray = new DoubleCollection(new double[] { 4.5, 3.0 });
                }
                _edgeLayer.Children.Add(curve);

                Vector tipDir = endPt - c2;
                if (tipDir.Length < 0.5) tipDir = new Vector(0, downward ? 1 : -1);
                DrawArrowhead(endPt, tipDir, stroke);

                if (!string.IsNullOrEmpty(edge.Label))
                {
                    Point mid = EvalCubicBezier(startPt, c1, c2, endPt, 0.50);
                    DrawEdgePillLabel(mid, edge.Label, stroke);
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
            double w = (maxChars * 7.3) + 34.0;
            w = WidgetTheme.ClampSafe(w, isHero ? 285 : 225, isHero ? 515 : 425);

            int lines = 1;
            if (!string.IsNullOrEmpty(n.Subtitle)) lines++;
            if (!string.IsNullOrEmpty(n.DetailLine1)) lines++;
            if (!string.IsNullOrEmpty(n.DetailLine2)) lines++;

            double h = 12.0 + (lines * 15.0);
            return new Size(Math.Round(w), Math.Round(Math.Max(44, h)));
        }

        private void DrawRichGraphNode(ForensicGraphNode node, Rect rect)
        {
            Brush bg;
            Brush border;
            Brush titleFg = Brushes.White;
            Brush subFg;
            Brush detailFg = FrozenBrush(226, 232, 240);
            Brush calloutFg = WidgetTheme.BrushCyan;
            CornerRadius radius = new CornerRadius(8);

            if (node.Kind == "Target")
            {
                bg = FrozenBrush(159, 18, 57);       // Rich Crimson Hero Card
                border = FrozenBrush(251, 113, 133);
                subFg = FrozenBrush(254, 205, 211);
                calloutFg = WidgetTheme.BrushCrimson;
            }
            else if (node.Kind == "Ancestor")
            {
                bg = FrozenBrush(146, 64, 14);       // Rich Amber Source/Parent Card
                border = FrozenBrush(251, 191, 36);
                subFg = FrozenBrush(254, 243, 199);
                calloutFg = WidgetTheme.BrushAmber;
            }
            else if (node.Kind == "Website")
            {
                bg = FrozenBrush(6, 78, 59);         // Deep Emerald Website Visited Card
                border = WidgetTheme.BrushEmerald;
                subFg = FrozenBrush(167, 243, 208);
                calloutFg = WidgetTheme.BrushEmerald;
            }
            else if (node.Kind == "AdFrame")
            {
                bg = FrozenBrush(113, 63, 18);       // Rich Gold/Bronze Ad & Iframe Container Card
                border = FrozenBrush(250, 204, 21);
                subFg = FrozenBrush(254, 240, 138);
                calloutFg = FrozenBrush(250, 204, 21);
            }
            else if (node.Kind == "Registry")
            {
                bg = FrozenBrush(46, 16, 101);       // Deep Violet Registry Card
                border = FrozenBrush(167, 139, 250);
                subFg = FrozenBrush(221, 214, 254);
                calloutFg = FrozenBrush(196, 181, 253);
            }
            else if (node.Kind == "Child")
            {
                bg = FrozenBrush(154, 52, 18);       // Deep Orange Executed Binary Card
                border = FrozenBrush(251, 146, 60);
                subFg = FrozenBrush(255, 237, 213);
                calloutFg = WidgetTheme.BrushGentleOrange;
            }
            else if (node.Kind == "NetBlocked")
            {
                bg = FrozenBrush(76, 5, 25);
                border = WidgetTheme.BrushCrimson;
                titleFg = FrozenBrush(254, 205, 211);
                subFg = WidgetTheme.BrushCrimson;
                calloutFg = WidgetTheme.BrushCrimson;
                radius = new CornerRadius(11);
            }
            else
            {
                bg = FrozenBrush(15, 35, 66);
                border = WidgetTheme.BrushCyan;
                titleFg = WidgetTheme.BrushTextPrimary;
                subFg = WidgetTheme.BrushCyan;
                calloutFg = WidgetTheme.BrushCyan;
                radius = new CornerRadius(11);
            }

            if (!string.IsNullOrEmpty(node.Callout))
            {
                TextBlock callout = WidgetTheme.MakeSingleLineText(
                    node.Callout,
                    9.2,
                    FontWeights.Bold,
                    calloutFg,
                    WidgetTheme.FontMono);
                Canvas.SetLeft(callout, rect.Left + 4);
                Canvas.SetTop(callout, rect.Top - 14);
                _nodeLayer.Children.Add(callout);
                _liveNodeCallouts[node.Id] = callout;
            }

            string dragTip = "Click to expand full card details (Copy & Screenshot) · [−] collapses leg · Right-click to expand folded legs · Drag edges/corner to resize" +
                (node.Pid > 0 && node.Kind != "Target" ? " · Double-click to pivot investigation" : "");

            Border box = new Border
            {
                Width = rect.Width,
                Height = rect.Height,
                Background = bg,
                BorderBrush = border,
                BorderThickness = new Thickness(node.Kind == "Target" ? 2.0 : 1.4),
                CornerRadius = radius,
                Padding = new Thickness(0),
                ClipToBounds = true,
                Cursor = Cursors.Hand,
                ToolTip = dragTip
            };

            // Click -> Expand Full-Detail Popup | Drag (>5px) -> Free Move Anywhere on Graph | Double-Click PID -> Pivot
            bool isPointerDown = false;
            bool hasDragged = false;
            Point downScrollPt = new Point();
            Point dragStartSurfacePt = new Point();
            Rect dragStartRect = rect;
            string capturedId = node.Id;
            ForensicGraphNode capturedNode = node;
            int pivotPid = node.Pid;
            string pivotTitle = node.Title;
            bool canPivot = (node.Pid > 0 && node.Kind != "Target" && _requestInvestigation != null);
            Brush normalBorder = border;

            box.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
                if (e.ClickCount == 2 && canPivot)
                {
                    isPointerDown = false;
                    CloseExpandedGraphNodePopup();
                    string cleanName = pivotTitle;
                    int paren = cleanName.IndexOf('(');
                    if (paren > 0) cleanName = cleanName.Substring(0, paren).Trim();
                    SetSearchTargetDisplay(pivotPid, cleanName, "");
                    _requestInvestigation(pivotPid, cleanName, "");
                    return;
                }

                isPointerDown = true;
                hasDragged = false;
                downScrollPt = e.GetPosition(_graphScroll);
                dragStartSurfacePt = e.GetPosition(_graphSurface);
                dragStartRect = _liveNodeRects[capturedId];
                Panel.SetZIndex(box, 100);
                box.BorderBrush = Brushes.White;
                box.CaptureMouse();
            };

            box.MouseMove += delegate(object s, MouseEventArgs e)
            {
                if (!isPointerDown) return;
                if (!hasDragged)
                {
                    Point curScrollPt = e.GetPosition(_graphScroll);
                    if ((curScrollPt - downScrollPt).Length < 5.0)
                    {
                        return;
                    }
                    hasDragged = true;
                    box.Cursor = Cursors.SizeAll;
                }

                Point cur = e.GetPosition(_graphSurface);
                double nx = Math.Max(4.0, Math.Round(dragStartRect.Left + (cur.X - dragStartSurfacePt.X)));
                double ny = Math.Max(15.0, Math.Round(dragStartRect.Top + (cur.Y - dragStartSurfacePt.Y)));
                Rect moved = new Rect(nx, ny, dragStartRect.Width, dragStartRect.Height);
                SetGraphNodePosition(capturedId, moved);
                EnsureGraphSurfaceSpansFullViewport();
                RedrawGraphEdges(_currentReport);
            };

            box.MouseLeftButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                if (!isPointerDown) return;
                isPointerDown = false;
                box.ReleaseMouseCapture();
                box.BorderBrush = normalBorder;
                box.Cursor = Cursors.Hand;
                Panel.SetZIndex(box, 20);
                e.Handled = true;

                if (!hasDragged)
                {
                    ShowExpandedGraphNodePopup(capturedNode, bg, normalBorder, subFg, calloutFg);
                }
            };

            // Right-click opens dark tactical menu to expand collapsed cards & all sub-cards folded into this card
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

            Grid inner = new Grid { Margin = new Thickness(9, 4, 7, 4), ClipToBounds = true };
            inner.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            inner.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Grid topHdr = new Grid();
            topHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            topHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            topHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock tTitle = WidgetTheme.MakeSingleLineText(node.Title ?? "—", 12.6, FontWeights.Bold, titleFg, WidgetTheme.FontMono);
            SetColumn(tTitle, 0);
            topHdr.Children.Add(tTitle);

            TextBlock foldedTxt = WidgetTheme.MakeSingleLineText("+0 folded", 9.4, FontWeights.Bold, WidgetTheme.BrushAmber, WidgetTheme.FontMono);
            Border foldedBadge = new Border
            {
                Background = FrozenBrush(15, 23, 42),
                BorderBrush = WidgetTheme.BrushAmber,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(3.5),
                Padding = new Thickness(5, 0.5, 5, 0.5),
                Margin = new Thickness(5, 0, 0, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Visibility = Visibility.Collapsed,
                Cursor = Cursors.Hand,
                Child = foldedTxt
            };
            foldedBadge.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
                OpenNodeCollapseExpandContextMenu(capturedNode, foldedBadge);
            };
            SetColumn(foldedBadge, 1);
            topHdr.Children.Add(foldedBadge);
            _nodeFoldedBadgeBorders[node.Id] = foldedBadge;
            _nodeFoldedBadgeTexts[node.Id] = foldedTxt;

            TextBlock collapseGlyph = new TextBlock
            {
                Text = "−",
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.5,
                FontWeight = FontWeights.Bold,
                Foreground = titleFg,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, -1, 0, 0)
            };
            Border collapseBtn = new Border
            {
                Width = 17,
                Height = 15,
                Background = new SolidColorBrush(Color.FromArgb(92, 6, 10, 20)),
                BorderBrush = border,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(3.5),
                Margin = new Thickness(5, 0, 0, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Cursor = Cursors.Hand,
                ToolTip = _nodeParentMap.ContainsKey(node.Id)
                    ? "Collapse this card and its downstream leg into the previous card (Right-click previous card to expand)"
                    : "Collapse / toggle downstream child legs into this root card (Right-click to expand)",
                Child = collapseGlyph
            };
            collapseBtn.MouseEnter += delegate { collapseBtn.BorderBrush = Brushes.White; };
            collapseBtn.MouseLeave += delegate { collapseBtn.BorderBrush = normalBorder; };
            collapseBtn.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
                CollapseGraphNodeLeg(capturedId);
            };
            collapseBtn.MouseLeftButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
            };
            SetColumn(collapseBtn, 2);
            topHdr.Children.Add(collapseBtn);

            SetRow(topHdr, 0);
            inner.Children.Add(topHdr);

            StackPanel detailStack = new StackPanel { VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 1, 4, 0) };
            bool startTall = rect.Height >= 84.0;
            TextBlock tSub = null;
            TextBlock d1 = null;
            TextBlock d2 = null;

            if (!string.IsNullOrEmpty(node.Subtitle))
            {
                tSub = WidgetTheme.MakeSingleLineText(node.Subtitle, 10.9, FontWeights.SemiBold, subFg, WidgetTheme.FontUi);
                if (startTall) tSub.TextWrapping = TextWrapping.Wrap;
                detailStack.Children.Add(tSub);
            }

            if (!string.IsNullOrEmpty(node.DetailLine1))
            {
                d1 = WidgetTheme.MakeSingleLineText(node.DetailLine1, 10.6, FontWeights.Normal, detailFg, WidgetTheme.FontMono);
                if (startTall) d1.TextWrapping = TextWrapping.Wrap;
                detailStack.Children.Add(d1);
            }

            if (!string.IsNullOrEmpty(node.DetailLine2))
            {
                d2 = WidgetTheme.MakeSingleLineText(node.DetailLine2, 10.6, FontWeights.Normal, detailFg, WidgetTheme.FontMono);
                if (startTall) d2.TextWrapping = TextWrapping.Wrap;
                detailStack.Children.Add(d2);
            }

            SetRow(detailStack, 1);
            inner.Children.Add(detailStack);
            cardHost.Children.Add(inner);

            // Interactive Edge & Bottom-Right Corner Resize Thumbs
            Thumb rightResizeThumb = new Thumb
            {
                Width = 6,
                Margin = new Thickness(0, 20, 0, 12),
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Stretch,
                Opacity = 0.01,
                Background = Brushes.Transparent,
                Cursor = Cursors.SizeWE,
                ToolTip = "Drag right edge to resize card width"
            };
            WireGraphNodeResizeThumb(capturedId, box, normalBorder, rightResizeThumb, true, false, tTitle, tSub, d1, d2);
            cardHost.Children.Add(rightResizeThumb);

            Thumb bottomResizeThumb = new Thumb
            {
                Height = 6,
                Margin = new Thickness(0, 0, 13, 0),
                HorizontalAlignment = HorizontalAlignment.Stretch,
                VerticalAlignment = VerticalAlignment.Bottom,
                Opacity = 0.01,
                Background = Brushes.Transparent,
                Cursor = Cursors.SizeNS,
                ToolTip = "Drag bottom edge to resize card height"
            };
            WireGraphNodeResizeThumb(capturedId, box, normalBorder, bottomResizeThumb, false, true, tTitle, tSub, d1, d2);
            cardHost.Children.Add(bottomResizeThumb);

            Grid cornerResizeHost = new Grid
            {
                Width = 13,
                Height = 13,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Bottom
            };
            TextBlock cornerResizeGlyph = new TextBlock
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
            };
            cornerResizeHost.Children.Add(cornerResizeGlyph);

            Thumb cornerResizeThumb = new Thumb
            {
                Opacity = 0.01,
                Background = Brushes.Transparent,
                Cursor = Cursors.SizeNWSE,
                ToolTip = "Drag corner to resize card"
            };
            WireGraphNodeResizeThumb(capturedId, box, normalBorder, cornerResizeThumb, true, true, tTitle, tSub, d1, d2);
            cornerResizeHost.Children.Add(cornerResizeThumb);
            cardHost.Children.Add(cornerResizeHost);

            box.Child = cardHost;
            Canvas.SetLeft(box, rect.Left);
            Canvas.SetTop(box, rect.Top);
            _nodeLayer.Children.Add(box);
            _liveNodeBoxes[node.Id] = box;
        }

        private void WireGraphNodeResizeThumb(
            string nodeId,
            Border box,
            Brush normalBorder,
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

                EnsureGraphSurfaceSpansFullViewport();
                RedrawGraphEdges(_currentReport);
            };

            thumb.DragCompleted += delegate
            {
                box.BorderBrush = normalBorder;
                Panel.SetZIndex(box, 20);
                EnsureGraphSurfaceSpansFullViewport();
                RedrawGraphEdges(_currentReport);
            };
        }

        private void OpenNodeCollapseExpandContextMenu(ForensicGraphNode node, UIElement placementTarget)
        {
            if (node == null) return;

            ContextMenu menu = BuildDarkGraphContextMenu();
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
                        WidgetTheme.BrushCyan,
                        true,
                        delegate
                        {
                            for (int k = 0; k < copyFolded.Count; k++)
                            {
                                RemoveSubtreeFromCollapsedSet(copyFolded[k]);
                            }
                            SyncCollapsedGraphVisibility();
                            if (_setFooterNotice != null)
                            {
                                _setFooterNotice(string.Format("Expanded all {0} collapsed legs folded into \"{1}\".", copyFolded.Count, node.Title));
                            }
                        }));
                }
            }
            else
            {
                menu.Items.Add(BuildDarkGraphMenuItem("No collapsed cards folded into this card", WidgetTheme.BrushTextMuted, false, null));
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
                    SyncCollapsedGraphVisibility();
                    if (_setFooterNotice != null) _setFooterNotice("Expanded all collapsed cards across the Flow Graph.");
                }));
            }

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

        private void DrawArrowhead(Point tip, Vector direction, Brush fill)
        {
            if (direction.Length < 0.001) direction = new Vector(0, 1);
            direction.Normalize();
            Vector perp = new Vector(-direction.Y, direction.X);
            Point b1 = tip - (direction * 8.5) + (perp * 4.5);
            Point b2 = tip - (direction * 8.5) - (perp * 4.5);

            Polygon poly = new Polygon
            {
                Fill = fill,
                Points = new PointCollection(new Point[] { tip, b1, b2 })
            };
            _edgeLayer.Children.Add(poly);
        }

        private void DrawEdgePillLabel(Point center, string text, Brush accent)
        {
            Border tag = new Border
            {
                Background = WidgetTheme.BrushWindowBg,
                BorderBrush = accent,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 1.5, 6, 1.5)
            };
            TextBlock tb = WidgetTheme.MakeSingleLineText(text, 9.8, FontWeights.Bold, accent, WidgetTheme.FontUi);
            tag.Child = tb;
            double estW = (text.Length * 6.0) + 14;
            Canvas.SetLeft(tag, center.X - (estW / 2.0));
            Canvas.SetTop(tag, center.Y - 10);
            Panel.SetZIndex(tag, 50);
            _edgeLayer.Children.Add(tag);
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

        private static TextBlock AddMetricCell(Grid host, int col, string label, string val, Brush valBrush)
        {
            StackPanel sp = new StackPanel { Margin = new Thickness(0, 0, 8, 2) };
            sp.Children.Add(WidgetTheme.MakeSingleLineText(label, 10.1, FontWeights.SemiBold, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi));
            TextBlock tb = WidgetTheme.MakeSingleLineText(val, 11.6, FontWeights.Bold, valBrush, WidgetTheme.FontMono);
            sp.Children.Add(tb);
            SetColumn(sp, col);
            host.Children.Add(sp);
            return tb;
        }

        private static TextBlock AddKeyValRow(StackPanel parent, string label, string val, Brush valBrush, bool allowWrap)
        {
            Grid g = new Grid { Margin = new Thickness(0, 2, 0, 2) };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(142) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            TextBlock lbl = WidgetTheme.MakeSingleLineText(label, 10.6, FontWeights.SemiBold, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            lbl.VerticalAlignment = VerticalAlignment.Top;
            TextBlock tb;
            if (allowWrap)
            {
                tb = new TextBlock
                {
                    Text = val,
                    FontSize = 11.0,
                    Foreground = valBrush,
                    FontFamily = WidgetTheme.FontUi,
                    TextWrapping = TextWrapping.Wrap
                };
            }
            else
            {
                tb = WidgetTheme.MakeSingleLineText(val, 11.0, FontWeights.SemiBold, valBrush, WidgetTheme.FontMono);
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

            // Clicking anywhere off the popup card on the backdrop closes the popup!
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
            // Prevent clicks inside the popup card from bubbling to the dismiss backdrop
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
            _nodePopupCopyBtn.ToolTip = "Copy all full card forensic details to clipboard";
            _nodePopupCopyBtn.Click += delegate { CopyActivePopupNodeToClipboard(); };

            Button screenshotBtn = WidgetTheme.MakeTacticalButton("Screenshot", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(11, 4, 11, 4));
            screenshotBtn.Margin = new Thickness(0, 0, 8, 0);
            screenshotBtn.ToolTip = "Capture a PNG screenshot of this forensic card and choose where to save it";
            screenshotBtn.Click += delegate { SaveActivePopupNodeScreenshotInteractive(); };

            Button closeXBtn = WidgetTheme.MakeTacticalButton("X", WidgetTheme.BrushCrimson, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushCrimson, new Thickness(10, 4, 10, 4));
            closeXBtn.ToolTip = "Close expanded card view (or click anywhere outside this card)";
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
                    Brush hBg = n.Kind == "AdFrame" ? FrozenBrush(113, 63, 18) : WidgetTheme.BrushHeaderBg;
                    Brush bBr = n.Kind == "AdFrame" ? FrozenBrush(250, 204, 21) : WidgetTheme.BrushCyan;
                    Brush sBr = n.Kind == "AdFrame" ? FrozenBrush(254, 240, 138) : WidgetTheme.BrushTextSecondary;
                    ShowExpandedGraphNodePopup(n, hBg, bBr, sBr, bBr);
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

            // Render _nodePopupCard via VisualBrush into (0, 0, pxW, pxH) so centered parent offsets never crop the card!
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
        // SCREENSHOT / SAVE CURRENTLY DISPLAYED FLOW GRAPH AS PHOTO (EXCLUDES COLLAPSED LEGS)
        // =========================================================================
        private RenderTargetBitmap RenderDisplayedFlowGraphBitmap()
        {
            if (_graphSurface == null) return null;

            SyncCollapsedGraphVisibility();

            double minX = double.MaxValue;
            double minY = double.MaxValue;
            double maxX = 0.0;
            double maxY = 0.0;
            int visibleCount = 0;

            foreach (KeyValuePair<string, Rect> kv in _liveNodeRects)
            {
                if (IsNodeHiddenByCollapse(kv.Key)) continue;
                visibleCount++;
                Rect r = kv.Value;
                double topBound = _liveNodeCallouts.ContainsKey(kv.Key) ? (r.Top - 18.0) : (r.Top - 6.0);
                if (r.Left - 14.0 < minX) minX = r.Left - 14.0;
                if (topBound < minY) minY = topBound;
                if (r.Right + 14.0 > maxX) maxX = r.Right + 14.0;
                if (r.Bottom + 14.0 > maxY) maxY = r.Bottom + 14.0;
            }

            if (_edgeLayer != null)
            {
                for (int i = 0; i < _edgeLayer.Children.Count; i++)
                {
                    Border pill = _edgeLayer.Children[i] as Border;
                    if (pill == null || pill.Visibility != Visibility.Visible) continue;
                    double px = Canvas.GetLeft(pill);
                    double py = Canvas.GetTop(pill);
                    double pw = pill.ActualWidth > 0 ? pill.ActualWidth : 90.0;
                    double ph = pill.ActualHeight > 0 ? pill.ActualHeight : 20.0;
                    if (!double.IsNaN(px) && visibleCount > 0)
                    {
                        if (px - 10.0 < minX) minX = px - 10.0;
                        if (px + pw + 10.0 > maxX) maxX = px + pw + 10.0;
                    }
                    if (!double.IsNaN(py) && visibleCount > 0)
                    {
                        if (py - 10.0 < minY) minY = py - 10.0;
                        if (py + ph + 10.0 > maxY) maxY = py + ph + 10.0;
                    }
                }
            }

            double cropX;
            double cropY;
            double cropW;
            double cropH;

            if (visibleCount == 0)
            {
                cropX = 0.0;
                cropY = 0.0;
                cropW = Math.Max(360.0, _graphSurface.ActualWidth > 0 ? _graphSurface.ActualWidth : _graphSurface.Width);
                cropH = Math.Max(140.0, _graphSurface.ActualHeight > 0 ? _graphSurface.ActualHeight : _graphSurface.Height);
            }
            else
            {
                cropX = Math.Max(0.0, Math.Floor(minX));
                cropY = Math.Max(0.0, Math.Floor(minY));
                cropW = Math.Max(240.0, Math.Ceiling(maxX - cropX));
                cropH = Math.Max(90.0, Math.Ceiling(maxY - cropY));
            }

            double prevScaleX = _graphScale != null ? _graphScale.ScaleX : 1.0;
            double prevScaleY = _graphScale != null ? _graphScale.ScaleY : 1.0;
            try
            {
                if (_graphScale != null)
                {
                    _graphScale.ScaleX = 1.0;
                    _graphScale.ScaleY = 1.0;
                }
                if (_graphSurface.Width < cropX + cropW) _graphSurface.Width = cropX + cropW;
                if (_graphSurface.Height < cropY + cropH) _graphSurface.Height = cropY + cropH;
                _graphSurface.UpdateLayout();

                double exportScale = WidgetTheme.ClampSafe(Math.Max(1.15, _zoomFactor), 1.0, 2.0);
                int padPx = 16;
                int bodyW = (int)Math.Max(240, Math.Round(cropW * exportScale));
                int bodyH = (int)Math.Max(90, Math.Round(cropH * exportScale));
                int totalW = bodyW + (padPx * 2);
                int totalH = bodyH + (padPx * 2);

                DrawingVisual dv = new DrawingVisual();
                using (DrawingContext dc = dv.RenderOpen())
                {
                    dc.DrawRectangle(WidgetTheme.BrushInputBg, new Pen(WidgetTheme.BrushBorderBright, 1.5), new Rect(0, 0, totalW, totalH));
                    VisualBrush vb = new VisualBrush(_graphSurface)
                    {
                        Viewbox = new Rect(cropX, cropY, cropW, cropH),
                        ViewboxUnits = BrushMappingMode.Absolute,
                        Stretch = Stretch.Fill
                    };
                    dc.DrawRectangle(vb, null, new Rect(padPx, padPx, bodyW, bodyH));
                }

                RenderTargetBitmap rtb = new RenderTargetBitmap(totalW, totalH, 96, 96, PixelFormats.Pbgra32);
                rtb.Render(dv);
                return rtb;
            }
            finally
            {
                if (_graphScale != null)
                {
                    _graphScale.ScaleX = prevScaleX;
                    _graphScale.ScaleY = prevScaleY;
                }
                _graphSurface.UpdateLayout();
            }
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
