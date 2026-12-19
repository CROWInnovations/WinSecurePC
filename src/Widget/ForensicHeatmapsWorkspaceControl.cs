using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    /// <summary>
    /// Forensics 4-Mode Real-Data Heatmap Workspace (v1.7.0):
    ///   0) World Country Callouts Heatmap (sovereign country outlines + callout/byte heat shading)
    ///   1) Calendar Daily Outbound/Total Usage Heatmap + Click-to-Drill 24-Hour Breakdown Heatmap
    ///   2) Services & Processes Usage Heatmap (with [x] Services and [x] Processes filter checkboxes)
    ///   3) Blue-Team Exfiltration Asymmetry & Port x Trust Surface Matrix
    /// Driven 100% by measured telemetry (zero synthetic or placeholder values).
    /// </summary>
    public sealed class ForensicHeatmapsWorkspaceControl : Grid
    {
        private sealed class CountryPolyDef
        {
            public string Code;
            public string Name;
            public double[] LonLatPairs;

            public CountryPolyDef(string code, string name, double[] lonLatPairs)
            {
                Code = code;
                Name = name;
                LonLatPairs = lonLatPairs;
            }
        }

        private sealed class CountryRowVm
        {
            public HeatmapCountryBucket Source { get; set; }
            public string CountryCode { get; set; }
            public string CountryName { get; set; }
            public string TrustTag { get; set; }
            public long TotalBytes { get; set; }
            public long BytesSent { get; set; }
            public int CalloutCount { get; set; }
            public int BlockedCount { get; set; }
            public string TotalDisplay { get; set; }
            public string SentDisplay { get; set; }
            public string CalloutsDisplay { get; set; }
        }

        private sealed class CityRowVm
        {
            public HeatmapCityEndpointBucket Source { get; set; }
            public string CountryCode { get; set; }
            public string CityStateDisplay { get; set; }
            public string EndpointsDisplay { get; set; }
            public long TotalBytes { get; set; }
            public long BytesSent { get; set; }
            public int CalloutCount { get; set; }
            public string TotalDisplay { get; set; }
            public string CalloutsDisplay { get; set; }

            public string DomainRegistrationSummary { get { return Source != null ? Source.DomainRegistrationSummary : "—"; } }
            public string AuthoritativeDnsSummary { get { return Source != null ? Source.AuthoritativeDnsSummary : "—"; } }
            public string WebHostingSummary { get { return Source != null ? Source.WebHostingSummary : "—"; } }
            public string DomainInfraTooltip { get { return Source != null ? Source.DomainInfraTooltip : ""; } }
        }

        private sealed class ActorRowVm
        {
            public HeatmapActorBucket Source { get; set; }
            public string TypeBadge { get; set; }
            public string DisplayName { get; set; }
            public long TotalBytes { get; set; }
            public long BytesSent { get; set; }
            public int SessionCount { get; set; }
            public string SentDisplay { get; set; }
            public string TotalDisplay { get; set; }
            public string FlowsDisplay { get; set; }
        }

        private readonly Action<string, string, string, bool> _requestQueryBackend;
        private readonly Action<int, string, string> _pivotToProcessGraph;
        private readonly Action<string> _setFooterNotice;
        private readonly bool _isPopoutInstance;

        private TextBlock _tzBadgeText;
        private readonly Dictionary<string, Button> _windowPresetBtns = new Dictionary<string, Button>(StringComparer.OrdinalIgnoreCase);
        private string _activeWindowPreset = "12h";
        private bool _suppressTimeframeBoxEditEvents;

        public string ActiveWindowPresetForVerify { get { return _activeWindowPreset; } }
        public ComboBox TimeframeComboForVerify
        {
            get
            {
                ComboBox cb;
                WidgetTheme.TryGetBoundForensicsTimeframeCombo(_windowPresetBtns, out cb);
                return cb;
            }
        }
        private TextBox _fromDateBox;
        private TextBox _fromTimeBox;
        private TextBox _toDateBox;
        private TextBox _toTimeBox;
        private TextBox _searchFilterBox;

        private readonly Button[] _modeTabBtns = new Button[4];
        private Border _modeTabBannerBorder;
        private int _activeModeIndex;

        public int ActiveModeIndex
        {
            get { return _activeModeIndex; }
        }

        // Contextual mode options in toolbar
        private StackPanel _worldOptionsPanel;
        private Button _worldMetricBytesBtn;
        private Button _worldMetricCallsBtn;
        private bool _worldMetricByCallouts;

        private StackPanel _calendarOptionsPanel;
        private Button _calMetricOutBtn;
        private Button _calMetricTotBtn;
        private bool _calendarUseTotalMetric;

        private StackPanel _actorOptionsPanel;
        private CheckBox _chkShowServices;
        private CheckBox _chkShowProcesses;
        private Button _actorMetricTotBtn;
        private Button _actorMetricOutBtn;
        private bool _actorUseOutboundOnly;
        private bool _suppressActorCheckEvents;

        // Top KPI summary strip + main capture stage (screenshotted cleanly to PNG)
        private Border _queryFilterBarBorder;
        private Border _topSummaryHeaderCard;
        private Border _captureStageBorder;
        private TextBlock _stageTitleText;
        private TextBlock _stageSubtitleText;
        private TextBlock _kpiCountriesVal;
        private TextBlock _kpiOutboundVal;
        private TextBlock _kpiTotalVal;
        private TextBlock _kpiActorsVal;
        private TextBlock _kpiLanVal;

        // 4 stage containers
        private Grid _worldStageGrid;
        private ColumnDefinition _worldRightColDef;
        private Border _worldMapFrameBorder;
        private Grid _worldRightInspectorGrid;
        private Grid _worldMapContainer;
        private Canvas _worldMapCanvas;
        private InteractiveWorldGlobeControl _heatmapWorldGlobe;
        private bool _isWorldHeatmapFullPage;

        public InteractiveWorldGlobeControl WorldGlobeForVerify
        {
            get { return _heatmapWorldGlobe; }
        }

        public bool IsWorldHeatmapFullPage
        {
            get { return _isWorldHeatmapFullPage; }
        }
        private DataGrid _countryGrid;
        private DataGrid _cityEndpointsGrid;
        private Button _rightTabCountriesBtn;
        private Button _rightTabCitiesBtn;
        private bool _showingCitiesRightTab;
        private Button _worldBackResetBtn = null;
        private Border _worldSelectedFlagHost;
        private TextBlock _worldSelectedTitle;
        private TextBlock _worldSelectedMeta;
        private TextBlock _worldSelectedDetails;
        private TextBlock _worldZoomReadout = null;
        private string _selectedCountryCode = "";
        private string _focusedCountryIso2 = "";
        private HeatmapCityEndpointBucket _selectedCityBucket;
        private WorldCountryAtlas _worldAtlas;
        private double _worldZoom = 1.0;
        private double _worldPanX;
        private double _worldPanY;
        private bool _isPanningWorld;
        private bool _worldDragMoved;
        private Point _worldPanStartMouse;
        private double _worldPanStartX;
        private double _worldPanStartY;

        private Grid _calendarStageGrid;
        private TextBlock _calendarMonthTitle;
        private UniformGrid _calendarDaysGrid;
        private TextBlock _hourlyHeaderTitle;
        private TextBlock _hourlyHeaderSub;
        private UniformGrid _hourlyCellsGrid;
        private TextBlock _selectedHourDetailText;
        private DateTime _displayedMonthFirstDay;
        private string _selectedCalendarDateKey = "";
        private int _selectedHourIndex = -1;

        private Grid _actorsStageGrid;
        private Canvas _actorsTreemapCanvas;
        private DataGrid _actorsGrid;
        private TextBlock _actorSelectedTitle;
        private TextBlock _actorSelectedDetails;
        private HeatmapActorBucket _selectedActorBucket;

        private Grid _matrixStageGrid;
        private Grid _matrixTableGrid;
        private TextBlock _matrixEvidenceTitle;
        private TextBlock _matrixEvidenceBody;
        private HeatmapBlueTeamRow _selectedMatrixRow;
        private HeatmapMatrixCell _selectedMatrixCell;

        private ForensicHeatmapReport _latestReport;
        private LiveMapPopoutWindow _activePopoutWin;
        private bool _hasSnapshotHostOrigin;
        private double _snapshotHostOriginLon;
        private double _snapshotHostOriginLat;
        private string _snapshotHostOriginLabel = "";

        public void UpdateHostOriginFromSnapshot(TelemetrySnapshot snap)
        {
            double lon, lat;
            string lbl;
            if (GeoIpCityDatabase.TryResolveHostOriginFromSnapshot(snap, out lon, out lat, out lbl))
            {
                _hasSnapshotHostOrigin = true;
                _snapshotHostOriginLon = lon;
                _snapshotHostOriginLat = lat;
                _snapshotHostOriginLabel = lbl;
            }
            else if (snap != null && snap.EmergencyLockdownActive)
            {
                _hasSnapshotHostOrigin = false;
                _snapshotHostOriginLon = 0.0;
                _snapshotHostOriginLat = 0.0;
                _snapshotHostOriginLabel = "";
            }
            if (_heatmapWorldGlobe != null)
            {
                if (_hasSnapshotHostOrigin)
                {
                    _heatmapWorldGlobe.SetHostOrigin(true, _snapshotHostOriginLon, _snapshotHostOriginLat, _snapshotHostOriginLabel);
                }
                else if (_latestReport != null && _latestReport.HasHostOrigin)
                {
                    _heatmapWorldGlobe.SetHostOrigin(true, _latestReport.HostOriginLongitude, _latestReport.HostOriginLatitude, _latestReport.HostOriginLabel);
                }
                else
                {
                    _heatmapWorldGlobe.SetHostOrigin(false, 0.0, 0.0, "");
                }
            }
        }
        private ForensicHeatmapsWorkspaceControl _popoutHeatmapControl;

        public bool HasLoadedReport
        {
            get { return _latestReport != null; }
        }

        private static readonly CountryPolyDef[] WorldPolygons = BuildWorldPolygonDefinitions();
        private static readonly Dictionary<string, Point> CountryCentroids = BuildCountryCentroids();

        public DataGrid PrimaryGrid
        {
            get
            {
                if (_activeModeIndex == 0) return _countryGrid;
                if (_activeModeIndex == 2) return _actorsGrid;
                return _countryGrid;
            }
        }

        public int ActiveHeatmapMode
        {
            get { return _activeModeIndex; }
        }

        public string SelectedCalendarDateKey
        {
            get { return _selectedCalendarDateKey; }
        }

        public ForensicHeatmapsWorkspaceControl(
            Action<string, string, string, bool> requestQueryBackend,
            Action<int, string, string> pivotToProcessGraph,
            Action<string> setFooterNotice)
            : this(requestQueryBackend, pivotToProcessGraph, setFooterNotice, false)
        {
        }

        public ForensicHeatmapsWorkspaceControl(
            Action<string, string, string, bool> requestQueryBackend,
            Action<int, string, string> pivotToProcessGraph,
            Action<string> setFooterNotice,
            bool isPopoutInstance)
        {
            _requestQueryBackend = requestQueryBackend;
            _pivotToProcessGraph = pivotToProcessGraph;
            _setFooterNotice = setFooterNotice;
            _isPopoutInstance = isPopoutInstance;
            _worldAtlas = WorldCountryAtlas.LoadDefault(AppDomain.CurrentDomain.BaseDirectory);

            DateTime nowZone = UserDisplaySettings.Current.ConvertUtcToDisplayZone(DateTime.UtcNow);
            _displayedMonthFirstDay = new DateTime(nowZone.Year, nowZone.Month, 1);
            _selectedCalendarDateKey = nowZone.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 0: Timeframe & Filter Bar
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 1: 4-Mode Selector + Contextual Controls + Screenshot/Fullscreen
            RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // 2: Capture Stage (KPI Ribbon + Active Heatmap)

            BuildQueryFilterBar();
            BuildModeSelectorBar();
            BuildCaptureStage();

            SelectHeatmapMode(0);

            UserDisplaySettings.SettingsChanged += delegate
            {
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_tzBadgeText != null)
                    {
                        _tzBadgeText.Text = UserDisplaySettings.Current.TimezoneShortBadge;
                    }
                    SelectHeatmapMode(_activeModeIndex);
                }));
            };
        }

        private void BuildQueryFilterBar()
        {
            Border bar = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 0, 0, 6)
            };

            StackPanel stack = new StackPanel();

            StackPanel rightFilter = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(10, 0, 0, 0)
            };
            TextBlock fLbl = WidgetTheme.MakeSingleLineText("Filter:", 10.5, FontWeights.SemiBold, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            fLbl.Margin = new Thickness(0, 0, 5, 0);
            fLbl.VerticalAlignment = VerticalAlignment.Center;
            rightFilter.Children.Add(fLbl);

            _searchFilterBox = new TextBox
            {
                Width = 210,
                Height = 24,
                Padding = new Thickness(6, 2, 6, 2),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.0,
                Foreground = WidgetTheme.BrushTextPrimary,
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CaretBrush = WidgetTheme.BrushCyan,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = "Optional filter by country, domain, IP, service, or process..."
            };
            _searchFilterBox.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Enter) ExecuteQueryNow();
            };
            rightFilter.Children.Add(_searchFilterBox);

            Button refreshBtn = WidgetTheme.MakeTacticalButton("↻ Refresh", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(8, 2.5, 8, 2.5));
            refreshBtn.MinHeight = 24;
            refreshBtn.Margin = new Thickness(6, 0, 0, 0);
            refreshBtn.ToolTip = "Recompute all 4 forensic heatmaps from measured transfer & callout records";
            refreshBtn.Click += delegate { ExecuteQueryNow(); };
            rightFilter.Children.Add(refreshBtn);

            if (!string.IsNullOrEmpty("")) { }

            Button clearBtn = WidgetTheme.MakeTacticalButton("Reset", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(7, 2.5, 7, 2.5));
            clearBtn.MinHeight = 24;
            clearBtn.Margin = new Thickness(4, 0, 0, 0);
            clearBtn.Click += delegate
            {
                _searchFilterBox.Text = "";
                SelectHeatmapWindowPreset("12h", true);
            };
            rightFilter.Children.Add(clearBtn);

            Grid rowA = WidgetTheme.CreateStandardForensicsTimeframeRow(
                _windowPresetBtns,
                delegate(string preset) { SelectHeatmapWindowPreset(preset, true); },
                delegate
                {
                    _activeWindowPreset = "Custom";
                    WidgetTheme.SyncForensicsTimeframePresets(_windowPresetBtns, _activeWindowPreset);
                    ExecuteQueryNow();
                },
                rightFilter,
                out _tzBadgeText,
                out _fromDateBox,
                out _fromTimeBox,
                out _toDateBox,
                out _toTimeBox);
            TextChangedEventHandler onCustomBoxEdited = delegate
            {
                if (_suppressTimeframeBoxEditEvents) return;
                _activeWindowPreset = "Custom";
                WidgetTheme.SyncForensicsTimeframePresets(_windowPresetBtns, _activeWindowPreset);
            };
            _fromDateBox.TextChanged += onCustomBoxEdited;
            _fromTimeBox.TextChanged += onCustomBoxEdited;
            _toDateBox.TextChanged += onCustomBoxEdited;
            _toTimeBox.TextChanged += onCustomBoxEdited;
            SelectHeatmapWindowPreset("12h", false);
            stack.Children.Add(rowA);

            bar.Child = stack;
            _queryFilterBarBorder = bar;
            SetRow(bar, 0);
            Children.Add(bar);
        }

        public Button[] ModeTabButtons { get { return _modeTabBtns; } }
        public Action OnModeChanged { get; set; }

        private void BuildModeSelectorBar()
        {
            Border modeBar = new Border
            {
                BorderThickness = new Thickness(1.6, 1.6, 1.6, 0),
                CornerRadius = new CornerRadius(6, 6, 0, 0),
                Padding = new Thickness(8, 4, 8, 0),
                Margin = new Thickness(0)
            };
            _modeTabBannerBorder = modeBar;
            SurfaceThemePalette.ApplyTabBannerStrip(modeBar, "banner.subsub_tabs");

            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 0: 4 Mode Tabs
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) }); // 1: Contextual Controls
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // 2: Screenshot + Full Screen

            StackPanel tabsRow = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Bottom
            };

            string[] modeTitles = new string[]
            {
                "🌍 World Callouts",
                "📅 Calendar & 24h",
                "⚙ Services & Procs",
                "🛡 Exposure Matrix"
            };
            string[] modeTips = new string[]
            {
                "World map outlining countries shaded by real IP and domain web traffic callouts and data volume",
                "Monthly calendar heatmap of outbound/total daily data usage — click any day for its 24-hour hourly breakdown",
                "Services and processes with the highest data usage — filter by only Services, only Processes, or both",
                "Blue-Team forensics matrix crossing top Services & Processes against 8 protocol, port, foreign-geo, and exfiltration vectors"
            };

            for (int i = 0; i < 4; i++)
            {
                int captured = i;
                Button b = WidgetTheme.MakeCardDeckTabButton(
                    modeTitles[i],
                    WidgetTheme.BrushTextSecondary,
                    Brushes.Transparent,
                    Brushes.Transparent,
                    new Thickness(11, 5, 11, 5));
                b.FontSize = 11.6;
                b.MinHeight = 30;
                b.Margin = new Thickness(0, 0, 5, 0);
                b.ToolTip = modeTips[i];
                b.Click += delegate { SelectHeatmapMode(captured); };
                _modeTabBtns[i] = b;
                tabsRow.Children.Add(b);
            }
            SetColumn(tabsRow, 0);
            g.Children.Add(tabsRow);

            // Contextual controls host
            StackPanel ctxHost = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(8, 0, 8, 0)
            };

            // Mode 0 options: By Data Volume vs By Callouts
            _worldOptionsPanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            TextBlock wmLbl = WidgetTheme.MakeSingleLineText("Heat Metric:", 10.4, FontWeights.Bold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi);
            wmLbl.VerticalAlignment = VerticalAlignment.Center;
            wmLbl.Margin = new Thickness(0, 0, 5, 0);
            _worldOptionsPanel.Children.Add(wmLbl);

            _worldMetricBytesBtn = WidgetTheme.MakeTacticalButton("Data Volume", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(8, 2.5, 8, 2.5));
            _worldMetricBytesBtn.MinHeight = 23;
            _worldMetricBytesBtn.Margin = new Thickness(0, 0, 4, 0);
            _worldMetricBytesBtn.Click += delegate
            {
                _worldMetricByCallouts = false;
                SyncSubMetricButtons();
                RenderWorldCountryMap();
            };
            _worldOptionsPanel.Children.Add(_worldMetricBytesBtn);

            _worldMetricCallsBtn = WidgetTheme.MakeTacticalButton("Callout Count", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2.5, 8, 2.5));
            _worldMetricCallsBtn.MinHeight = 23;
            _worldMetricCallsBtn.Click += delegate
            {
                _worldMetricByCallouts = true;
                SyncSubMetricButtons();
                RenderWorldCountryMap();
            };
            _worldOptionsPanel.Children.Add(_worldMetricCallsBtn);
            ctxHost.Children.Add(_worldOptionsPanel);

            // Mode 1 options: Outbound (↑) vs Total Data
            _calendarOptionsPanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Visibility = Visibility.Collapsed };
            TextBlock cmLbl = WidgetTheme.MakeSingleLineText("Daily Metric:", 10.4, FontWeights.Bold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi);
            cmLbl.VerticalAlignment = VerticalAlignment.Center;
            cmLbl.Margin = new Thickness(0, 0, 5, 0);
            _calendarOptionsPanel.Children.Add(cmLbl);

            _calMetricOutBtn = WidgetTheme.MakeTacticalButton("Outbound (↑)", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(8, 2.5, 8, 2.5));
            _calMetricOutBtn.MinHeight = 23;
            _calMetricOutBtn.Margin = new Thickness(0, 0, 4, 0);
            _calMetricOutBtn.Click += delegate
            {
                _calendarUseTotalMetric = false;
                SyncSubMetricButtons();
                RenderCalendarAndHourly();
            };
            _calendarOptionsPanel.Children.Add(_calMetricOutBtn);

            _calMetricTotBtn = WidgetTheme.MakeTacticalButton("Total (↑+↓)", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2.5, 8, 2.5));
            _calMetricTotBtn.MinHeight = 23;
            _calMetricTotBtn.Click += delegate
            {
                _calendarUseTotalMetric = true;
                SyncSubMetricButtons();
                RenderCalendarAndHourly();
            };
            _calendarOptionsPanel.Children.Add(_calMetricTotBtn);
            ctxHost.Children.Add(_calendarOptionsPanel);

            // Mode 2 options: [✓] Services & [✓] Processes Checkboxes + Metric toggle
            _actorOptionsPanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Visibility = Visibility.Collapsed };
            TextBlock acLbl = WidgetTheme.MakeSingleLineText("Display:", 10.4, FontWeights.Bold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi);
            acLbl.VerticalAlignment = VerticalAlignment.Center;
            acLbl.Margin = new Thickness(0, 0, 6, 0);
            _actorOptionsPanel.Children.Add(acLbl);

            _chkShowServices = new CheckBox
            {
                Content = "Services",
                IsChecked = true,
                Foreground = WidgetTheme.BrushTextPrimary,
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.2,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0),
                Cursor = Cursors.Hand,
                ToolTip = "Include Windows Services (svchost service roles, background daemons) in the usage heatmap"
            };
            _chkShowServices.Checked += OnActorFilterCheckChanged;
            _chkShowServices.Unchecked += OnActorFilterCheckChanged;
            _actorOptionsPanel.Children.Add(_chkShowServices);

            _chkShowProcesses = new CheckBox
            {
                Content = "Processes",
                IsChecked = true,
                Foreground = WidgetTheme.BrushTextPrimary,
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.2,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 12, 0),
                Cursor = Cursors.Hand,
                ToolTip = "Include user & application Processes in the usage heatmap"
            };
            _chkShowProcesses.Checked += OnActorFilterCheckChanged;
            _chkShowProcesses.Unchecked += OnActorFilterCheckChanged;
            _actorOptionsPanel.Children.Add(_chkShowProcesses);

            _actorMetricTotBtn = WidgetTheme.MakeTacticalButton("Total Usage", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(8, 2.5, 8, 2.5));
            _actorMetricTotBtn.MinHeight = 23;
            _actorMetricTotBtn.Margin = new Thickness(0, 0, 4, 0);
            _actorMetricTotBtn.Click += delegate
            {
                _actorUseOutboundOnly = false;
                SyncSubMetricButtons();
                RenderActorsHeatmap();
            };
            _actorOptionsPanel.Children.Add(_actorMetricTotBtn);

            _actorMetricOutBtn = WidgetTheme.MakeTacticalButton("Outbound (↑)", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2.5, 8, 2.5));
            _actorMetricOutBtn.MinHeight = 23;
            _actorMetricOutBtn.Click += delegate
            {
                _actorUseOutboundOnly = true;
                SyncSubMetricButtons();
                RenderActorsHeatmap();
            };
            _actorOptionsPanel.Children.Add(_actorMetricOutBtn);
            ctxHost.Children.Add(_actorOptionsPanel);

            SetColumn(ctxHost, 1);
            g.Children.Add(ctxHost);

            // Right actions: Screenshot + Popout Full Screen
            StackPanel rightActions = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };

            if (!_isPopoutInstance)
            {
                Button shotBtn = WidgetTheme.MakeForensicScreenshotButton(
                    delegate { return GetScreenshotCaptureTarget(); },
                    delegate { return Window.GetWindow(this); },
                    delegate { return GetActiveScreenshotSlug(); },
                    _setFooterNotice,
                    new Thickness(9, 3, 9, 3));
                shotBtn.Background = WidgetTheme.BrushCardBg;
                shotBtn.Margin = new Thickness(0, 0, 0, 3);
                rightActions.Children.Add(shotBtn);

                Button popBtn = WidgetTheme.MakeTacticalButton("⧉ Full Screen", WidgetTheme.BrushCyan, WidgetTheme.BrushCardBg, WidgetTheme.BrushCyan, new Thickness(9, 3, 9, 3));
                popBtn.MinHeight = 24;
                popBtn.Margin = new Thickness(6, 0, 0, 3);
                popBtn.ToolTip = "Pop out Forensic Heatmaps into a dedicated Full Screen SOC monitor window (with PNG Screenshot button)";
                popBtn.Click += delegate { OpenPopoutHeatmapWindow(); };
                rightActions.Children.Add(popBtn);
            }

            SetColumn(rightActions, 2);
            g.Children.Add(rightActions);

            modeBar.Child = g;
            SetRow(modeBar, 1);
            Children.Add(modeBar);
        }

        private void OnActorFilterCheckChanged(object sender, RoutedEventArgs e)
        {
            if (_suppressActorCheckEvents) return;
            RenderActorsHeatmap();
        }

        public void SetActorFilterFlags(bool showServices, bool showProcesses)
        {
            _suppressActorCheckEvents = true;
            try
            {
                if (_chkShowServices != null) _chkShowServices.IsChecked = showServices;
                if (_chkShowProcesses != null) _chkShowProcesses.IsChecked = showProcesses;
            }
            finally
            {
                _suppressActorCheckEvents = false;
            }
            RenderActorsHeatmap();
        }

        public FrameworkElement GetScreenshotCaptureTarget()
        {
            return (FrameworkElement)_captureStageBorder ?? this;
        }

        public string GetActiveScreenshotSlug()
        {
            if (_activeModeIndex == 0) return "ForensicHeatmap-WorldCountries";
            if (_activeModeIndex == 1)
            {
                string dk = !string.IsNullOrEmpty(_selectedCalendarDateKey) ? _selectedCalendarDateKey : "Month";
                return "ForensicHeatmap-Calendar-" + dk;
            }
            if (_activeModeIndex == 2)
            {
                bool s = _chkShowServices == null || _chkShowServices.IsChecked == true;
                bool p = _chkShowProcesses == null || _chkShowProcesses.IsChecked == true;
                string suffix = (s && p) ? "All" : (s ? "ServicesOnly" : (p ? "ProcessesOnly" : "Filtered"));
                return "ForensicHeatmap-Actors-" + suffix;
            }
            return "ForensicHeatmap-BlueTeamMatrix";
        }

        private void BuildCaptureStage()
        {
            _captureStageBorder = new Border
            {
                Background = WidgetTheme.BrushWindowBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1.7),
                CornerRadius = new CornerRadius(0, 0, 6, 6),
                Padding = new Thickness(10, 8, 10, 8)
            };

            Grid stageRoot = new Grid();
            stageRoot.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 0: Stage Title + Thermal Scale Legend + 5 KPI Counters
            stageRoot.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // 1: Active Heatmap Body

            // Row 0: Compact Header + Thermal Scale + KPI Strip
            Border topCard = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(10, 5, 10, 5),
                Margin = new Thickness(0, 0, 0, 7)
            };

            Grid hdrGrid = new Grid();
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.15, GridUnitType.Star) });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.5, GridUnitType.Star) });

            StackPanel titleSp = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            _stageTitleText = WidgetTheme.MakeSingleLineText("WORLD COUNTRY CALLOUTS HEATMAP", 12.0, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            titleSp.Children.Add(_stageTitleText);
            _stageSubtitleText = WidgetTheme.MakeSingleLineText("Measured global IP & domain destinations across sovereign borders", 10.4, FontWeights.Normal, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            titleSp.Children.Add(_stageSubtitleText);
            SetColumn(titleSp, 0);
            hdrGrid.Children.Add(titleSp);

            // 5-stop Thermal Scale Legend
            StackPanel legendRow = BuildThermalLegendStrip();
            legendRow.Margin = new Thickness(12, 0, 14, 0);
            SetColumn(legendRow, 1);
            hdrGrid.Children.Add(legendRow);

            // 5 Compact KPI cells
            UniformGrid kpiStrip = new UniformGrid { Columns = 5, VerticalAlignment = VerticalAlignment.Center };
            kpiStrip.Children.Add(MakeCompactKpiCell("COUNTRIES", "0", WidgetTheme.BrushCyan, out _kpiCountriesVal));
            kpiStrip.Children.Add(MakeCompactKpiCell("OUTBOUND (↑)", "0 B", WidgetTheme.BrushEmerald, out _kpiOutboundVal));
            kpiStrip.Children.Add(MakeCompactKpiCell("TOTAL DATA", "0 B", WidgetTheme.BrushTextPrimary, out _kpiTotalVal));
            kpiStrip.Children.Add(MakeCompactKpiCell("ACTORS", "0", WidgetTheme.BrushAmberBright, out _kpiActorsVal));
            kpiStrip.Children.Add(MakeCompactKpiCell("LOCAL LAN", "0 B", WidgetTheme.BrushTextSecondary, out _kpiLanVal));
            SetColumn(kpiStrip, 2);
            hdrGrid.Children.Add(kpiStrip);

            topCard.Child = hdrGrid;
            _topSummaryHeaderCard = topCard;
            SetRow(topCard, 0);
            stageRoot.Children.Add(topCard);

            // Row 1: Host for the 4 heatmap modes
            Grid bodyHost = new Grid();
            _worldStageGrid = BuildWorldCountryStage();
            _calendarStageGrid = BuildCalendarStage();
            _actorsStageGrid = BuildActorsStage();
            _matrixStageGrid = BuildBlueTeamMatrixStage();

            bodyHost.Children.Add(_worldStageGrid);
            bodyHost.Children.Add(_calendarStageGrid);
            bodyHost.Children.Add(_actorsStageGrid);
            bodyHost.Children.Add(_matrixStageGrid);

            SetRow(bodyHost, 1);
            stageRoot.Children.Add(bodyHost);

            _captureStageBorder.Child = stageRoot;
            SetRow(_captureStageBorder, 2);
            Children.Add(_captureStageBorder);
        }

        private static StackPanel BuildThermalLegendStrip()
        {
            StackPanel sp = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };
            TextBlock lbl = WidgetTheme.MakeSingleLineText("HEAT:", 9.4, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
            lbl.VerticalAlignment = VerticalAlignment.Center;
            lbl.Margin = new Thickness(0, 0, 5, 0);
            sp.Children.Add(lbl);

            string[] names = new string[] { "0 / Idle", "Low", "Mod", "High", "Peak" };
            double[] stops = new double[] { 0.0, 0.20, 0.45, 0.72, 0.96 };
            for (int i = 0; i < names.Length; i++)
            {
                SolidColorBrush fill;
                SolidColorBrush stroke;
                SolidColorBrush fg;
                EvaluateThermalBrushes(stops[i], false, out fill, out stroke, out fg);
                Border chip = new Border
                {
                    Background = fill,
                    BorderBrush = stroke,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(3),
                    Padding = new Thickness(5, 1.5, 5, 1.5),
                    Margin = new Thickness(0, 0, 3, 0),
                    VerticalAlignment = VerticalAlignment.Center
                };
                chip.Child = WidgetTheme.MakeSingleLineText(names[i], 9.0, FontWeights.SemiBold, fg, WidgetTheme.FontMono);
                sp.Children.Add(chip);
            }
            return sp;
        }

        private static Border MakeCompactKpiCell(string label, string initVal, Brush valBrush, out TextBlock valTb)
        {
            Border bd = new Border
            {
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1, 0, 0, 0),
                Padding = new Thickness(8, 0, 4, 0)
            };
            StackPanel sp = new StackPanel();
            sp.Children.Add(WidgetTheme.MakeSingleLineText(label, 8.8, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono));
            valTb = WidgetTheme.MakeSingleLineText(initVal, 11.8, FontWeights.Bold, valBrush, WidgetTheme.FontMono);
            sp.Children.Add(valTb);
            bd.Child = sp;
            return bd;
        }

        public void RefreshSurfaceColorsFast()
        {
            if (_modeTabBannerBorder != null)
            {
                SurfaceThemePalette.ApplyTabBannerStrip(_modeTabBannerBorder, "banner.subsub_tabs");
            }
            for (int i = 0; i < _modeTabBtns.Length; i++)
            {
                Button b = _modeTabBtns[i];
                if (b == null) continue;
                SurfaceThemePalette.StyleDropdownSubSubButton(b, SurfaceColorCatalog.GetHeatmapModeSurfaceKey(i), i == _activeModeIndex);
            }
            if (_captureStageBorder != null)
            {
                SurfaceThemePalette.ApplyShadedSurfaceToContainer(
                    _captureStageBorder,
                    _captureStageBorder,
                    SurfaceColorCatalog.GetHeatmapModeSurfaceKey(_activeModeIndex));
            }
        }

        public void SelectHeatmapMode(int modeIndex)
        {
            if (modeIndex < 0) modeIndex = 0;
            if (modeIndex > 3) modeIndex = 3;
            if (modeIndex != 0 && _isWorldHeatmapFullPage)
            {
                SetWorldHeatmapFullPage(false);
            }
            _activeModeIndex = modeIndex;

            if (_modeTabBannerBorder != null)
            {
                SurfaceThemePalette.ApplyTabBannerStrip(_modeTabBannerBorder, "banner.subsub_tabs");
            }
            for (int i = 0; i < _modeTabBtns.Length; i++)
            {
                Button b = _modeTabBtns[i];
                if (b == null) continue;
                bool active = (i == _activeModeIndex);
                SurfaceThemePalette.StyleDropdownSubSubButton(b, SurfaceColorCatalog.GetHeatmapModeSurfaceKey(i), active);
            }
            if (_captureStageBorder != null)
            {
                SurfaceThemePalette.ApplyShadedSurfaceToContainer(
                    _captureStageBorder,
                    _captureStageBorder,
                    SurfaceColorCatalog.GetHeatmapModeSurfaceKey(_activeModeIndex));
            }

            if (_worldOptionsPanel != null) _worldOptionsPanel.Visibility = (_activeModeIndex == 0) ? Visibility.Visible : Visibility.Collapsed;
            if (OnModeChanged != null) OnModeChanged();
            if (_calendarOptionsPanel != null) _calendarOptionsPanel.Visibility = (_activeModeIndex == 1) ? Visibility.Visible : Visibility.Collapsed;
            if (_actorOptionsPanel != null) _actorOptionsPanel.Visibility = (_activeModeIndex == 2) ? Visibility.Visible : Visibility.Collapsed;

            if (_worldStageGrid != null) _worldStageGrid.Visibility = (_activeModeIndex == 0) ? Visibility.Visible : Visibility.Collapsed;
            if (_calendarStageGrid != null) _calendarStageGrid.Visibility = (_activeModeIndex == 1) ? Visibility.Visible : Visibility.Collapsed;
            if (_actorsStageGrid != null) _actorsStageGrid.Visibility = (_activeModeIndex == 2) ? Visibility.Visible : Visibility.Collapsed;
            if (_matrixStageGrid != null) _matrixStageGrid.Visibility = (_activeModeIndex == 3) ? Visibility.Visible : Visibility.Collapsed;

            SyncSubMetricButtons();
            RenderActiveHeatmapStage();
        }

        private void SyncSubMetricButtons()
        {
            StyleTogglePill(_worldMetricBytesBtn, !_worldMetricByCallouts);
            StyleTogglePill(_worldMetricCallsBtn, _worldMetricByCallouts);
            StyleTogglePill(_calMetricOutBtn, !_calendarUseTotalMetric);
            StyleTogglePill(_calMetricTotBtn, _calendarUseTotalMetric);
            StyleTogglePill(_actorMetricTotBtn, !_actorUseOutboundOnly);
            StyleTogglePill(_actorMetricOutBtn, _actorUseOutboundOnly);
        }

        private static void StyleTogglePill(Button b, bool active)
        {
            if (b == null) return;
            b.Foreground = active ? WidgetTheme.BrushCyan : WidgetTheme.BrushTextSecondary;
            b.Background = active ? WidgetTheme.BrushCardBg : WidgetTheme.BrushCardAltBg;
            b.BorderBrush = active ? WidgetTheme.BrushCyan : WidgetTheme.BrushBorderBright;
            b.FontWeight = active ? FontWeights.Bold : FontWeights.SemiBold;
        }

        // ====================================================================
        // MODE 0: WORLD COUNTRY CALLOUTS HEATMAP (60-FPS 3D ROTATABLE GLOBE)
        // ====================================================================
        public void ToggleWorldHeatmapFullPage()
        {
            SetWorldHeatmapFullPage(!_isWorldHeatmapFullPage);
        }

        public void SetWorldHeatmapFullPage(bool expandFullPage)
        {
            _isWorldHeatmapFullPage = expandFullPage;
            if (_heatmapWorldGlobe != null)
            {
                _heatmapWorldGlobe.IsFullPageExpanded = _isWorldHeatmapFullPage;
            }
            if (_queryFilterBarBorder != null)
            {
                _queryFilterBarBorder.Visibility = _isWorldHeatmapFullPage ? Visibility.Collapsed : Visibility.Visible;
            }
            if (_modeTabBannerBorder != null)
            {
                _modeTabBannerBorder.Visibility = _isWorldHeatmapFullPage ? Visibility.Collapsed : Visibility.Visible;
            }
            if (_topSummaryHeaderCard != null)
            {
                _topSummaryHeaderCard.Visibility = _isWorldHeatmapFullPage ? Visibility.Collapsed : Visibility.Visible;
            }
            if (_worldRightInspectorGrid != null)
            {
                _worldRightInspectorGrid.Visibility = _isWorldHeatmapFullPage ? Visibility.Collapsed : Visibility.Visible;
            }
            if (_worldRightColDef != null)
            {
                _worldRightColDef.MinWidth = _isWorldHeatmapFullPage ? 0.0 : 290.0;
                _worldRightColDef.Width = _isWorldHeatmapFullPage
                    ? new GridLength(0.0, GridUnitType.Pixel)
                    : new GridLength(1.0, GridUnitType.Star);
            }
            if (_worldMapFrameBorder != null)
            {
                _worldMapFrameBorder.Margin = _isWorldHeatmapFullPage ? new Thickness(0) : new Thickness(0, 0, 8, 0);
            }
        }

        private Grid BuildWorldCountryStage()
        {
            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2.35, GridUnitType.Star) });
            _worldRightColDef = new ColumnDefinition { Width = new GridLength(1.0, GridUnitType.Star), MinWidth = 290 };
            g.ColumnDefinitions.Add(_worldRightColDef);

            Border mapFrame = new Border
            {
                Background = WidgetTheme.FreezeBrush(Color.FromRgb(7, 13, 22)),
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Margin = new Thickness(0, 0, 8, 0),
                ClipToBounds = true
            };
            _worldMapFrameBorder = mapFrame;

            _worldMapContainer = new Grid { ClipToBounds = true };
            _worldMapCanvas = new Canvas
            {
                Background = Brushes.Transparent,
                ClipToBounds = true,
                Visibility = Visibility.Collapsed
            };
            _worldMapContainer.Children.Add(_worldMapCanvas);

            _heatmapWorldGlobe = new InteractiveWorldGlobeControl(_worldAtlas, false);
            _heatmapWorldGlobe.OnToggleFullPageRequested = ToggleWorldHeatmapFullPage;
            _heatmapWorldGlobe.OnCountrySelected = delegate(string iso2, GlobeCountryMetric gm)
            {
                if (string.IsNullOrEmpty(iso2)) return;
                _selectedCountryCode = iso2;
                _focusedCountryIso2 = iso2;
                _selectedCityBucket = null;
                if (gm != null && gm.SourceBucket != null)
                {
                    UpdateSelectedCountryCard(gm.SourceBucket);
                }
                else
                {
                    WorldCountryFeature wf;
                    string cName = (_worldAtlas != null && _worldAtlas.TryGetFeature(iso2, out wf) && wf != null) ? wf.Name : iso2;
                    if (_worldSelectedTitle != null) _worldSelectedTitle.Text = string.Format("{0} ({1})  ·  0 Observed Callouts", cName, iso2);
                    if (_worldSelectedMeta != null) _worldSelectedMeta.Text = "Total: 0 B  ·  Calls: 0";
                    if (_worldSelectedDetails != null) _worldSelectedDetails.Text = string.Format("Selected {0} on 3D Globe — 0 measured callouts in this window.", cName);
                }
                RebuildCitiesTableRows();
            };
            _heatmapWorldGlobe.OnConnectionSelected = delegate(GlobeConnectionPoint cp)
            {
                if (cp == null) return;
                _selectedCountryCode = cp.CountryCode ?? "";
                if (_latestReport != null && _latestReport.CityEndpoints != null)
                {
                    for (int i = 0; i < _latestReport.CityEndpoints.Count; i++)
                    {
                        HeatmapCityEndpointBucket cb = _latestReport.CityEndpoints[i];
                        if (cb != null &&
                            string.Equals(cb.CountryCode, cp.CountryCode, StringComparison.OrdinalIgnoreCase) &&
                            (string.Equals(cb.City ?? "", cp.City ?? "", StringComparison.OrdinalIgnoreCase) ||
                             (Math.Abs(cb.Longitude - cp.Longitude) < 0.25 && Math.Abs(cb.Latitude - cp.Latitude) < 0.25)))
                        {
                            _selectedCityBucket = cb;
                            UpdateSelectedCityCard(cb);
                            SetRightTableMode(true);
                            break;
                        }
                    }
                }
            };
            _worldMapContainer.Children.Add(_heatmapWorldGlobe);

            mapFrame.Child = _worldMapContainer;
            SetColumn(mapFrame, 0);
            g.Children.Add(mapFrame);

            // Right Inspector + Countries / Cities & IPs Switchable Grid
            Grid rightCol = new Grid();
            _worldRightInspectorGrid = rightCol;
            rightCol.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            rightCol.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            rightCol.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Border selCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(10, 7, 10, 7),
                Margin = new Thickness(0, 0, 0, 6)
            };
            StackPanel selSp = new StackPanel();
            Grid selHdrRow = new Grid();
            selHdrRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            selHdrRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _worldSelectedFlagHost = new Border
            {
                Margin = new Thickness(0, 0, 9, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Visibility = Visibility.Collapsed
            };
            SetColumn(_worldSelectedFlagHost, 0);
            selHdrRow.Children.Add(_worldSelectedFlagHost);

            StackPanel selHdrText = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            _worldSelectedTitle = WidgetTheme.MakeSingleLineText("Click any country to zoom into states, cities & IPs", 11.6, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontUi);
            selHdrText.Children.Add(_worldSelectedTitle);
            _worldSelectedMeta = WidgetTheme.MakeSingleLineText("Measured sovereign & city callouts (Offline DB-IP City)", 10.1, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            _worldSelectedMeta.Margin = new Thickness(0, 2, 0, 0);
            selHdrText.Children.Add(_worldSelectedMeta);
            SetColumn(selHdrText, 1);
            selHdrRow.Children.Add(selHdrText);
            selSp.Children.Add(selHdrRow);

            _worldSelectedDetails = new TextBlock
            {
                Text = "Click any country on the map to zoom in and view states, prefectures, cities, observed IPs, and domains.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.5,
                Foreground = WidgetTheme.BrushTextPrimary,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 4, 0, 0)
            };
            selSp.Children.Add(_worldSelectedDetails);
            selCard.Child = selSp;
            SetRow(selCard, 0);
            rightCol.Children.Add(selCard);

            // Compact switcher between Countries table & Cities/IPs/Domains table
            StackPanel rightSwitch = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                Margin = new Thickness(0, 0, 0, 5)
            };
            _rightTabCountriesBtn = MakeDynamicLabelPillButton("Countries (0)", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan);
            _rightTabCountriesBtn.Margin = new Thickness(0, 0, 5, 0);
            _rightTabCountriesBtn.Click += delegate { SetRightTableMode(false); };
            rightSwitch.Children.Add(_rightTabCountriesBtn);

            _rightTabCitiesBtn = MakeDynamicLabelPillButton("Cities & IPs (0)", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder);
            _rightTabCitiesBtn.Margin = new Thickness(0, 0, 5, 0);
            _rightTabCitiesBtn.Click += delegate { SetRightTableMode(true); };
            rightSwitch.Children.Add(_rightTabCitiesBtn);

            Button editWorldTableColsBtn = WidgetTheme.MakeEditColumnsButton(
                delegate { return (_cityEndpointsGrid != null && _cityEndpointsGrid.Visibility == Visibility.Visible) ? _cityEndpointsGrid : _countryGrid; },
                _setFooterNotice,
                new Thickness(7, 2, 7, 2));
            editWorldTableColsBtn.MinHeight = 23;
            editWorldTableColsBtn.FontSize = 10.4;
            rightSwitch.Children.Add(editWorldTableColsBtn);

            SetRow(rightSwitch, 1);
            rightCol.Children.Add(rightSwitch);

            Grid tablesHost = new Grid();

            _countryGrid = new DataGrid();
            WidgetTheme.StyleDarkDataGrid(_countryGrid);
            WidgetTheme.SetGridCopyNoticeHandler(_countryGrid, _setFooterNotice);
            _countryGrid.Columns.Add(WidgetTheme.MakeAutoCol("CC", "CountryCode", true, 36, 48));
            _countryGrid.Columns.Add(WidgetTheme.MakeCountryFlagColumn("Country", "CountryCode", null, "CountryName", 125, 220, true));
            _countryGrid.Columns.Add(WidgetTheme.MakeAutoCol("Trust", "TrustTag", true, 52, 74));
            _countryGrid.Columns.Add(WidgetTheme.MakeRightAutoCol("Outbound ↑", "SentDisplay", "BytesSent", 74, 108));
            _countryGrid.Columns.Add(WidgetTheme.MakeRightAutoCol("Total", "TotalDisplay", "TotalBytes", 74, 108));
            _countryGrid.Columns.Add(WidgetTheme.MakeRightAutoCol("Calls", "CalloutsDisplay", "CalloutCount", 48, 72));
            WidgetTheme.RegisterTableColumnManager(_countryGrid, "heatmaps.countries");
            _countryGrid.SelectionChanged += delegate
            {
                CountryRowVm vm = _countryGrid.SelectedItem as CountryRowVm;
                if (vm != null && vm.Source != null)
                {
                    _selectedCountryCode = vm.CountryCode;
                    _selectedCityBucket = null;
                    UpdateSelectedCountryCard(vm.Source);
                    RenderWorldCountryMapCanvasOnly();
                }
            };
            _countryGrid.MouseDoubleClick += delegate
            {
                CountryRowVm vm = _countryGrid.SelectedItem as CountryRowVm;
                if (vm != null && !string.IsNullOrEmpty(vm.CountryCode))
                {
                    DrillIntoCountryOnMap(vm.CountryCode, vm.Source);
                }
            };
            _countryGrid.PreviewMouseRightButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                SelectDataGridRowUnderMouse(_countryGrid, e);
            };
            _countryGrid.ContextMenu = WidgetTheme.MakeBlueTeamContextMenu();
            _countryGrid.ContextMenuOpening += delegate(object s, ContextMenuEventArgs e)
            {
                CountryRowVm vm = _countryGrid.SelectedItem as CountryRowVm;
                if (vm == null || vm.Source == null) { e.Handled = true; return; }
                PopulateCountryContextMenu(_countryGrid.ContextMenu, vm.Source);
            };
            tablesHost.Children.Add(_countryGrid);

            _cityEndpointsGrid = new DataGrid { Visibility = Visibility.Collapsed };
            WidgetTheme.StyleDarkDataGrid(_cityEndpointsGrid);
            WidgetTheme.SetGridCopyNoticeHandler(_cityEndpointsGrid, _setFooterNotice);
            _cityEndpointsGrid.Columns.Add(WidgetTheme.MakeCountryFlagColumn("Country", "CountryCode", null, "CountryCode", 118, 175));
            _cityEndpointsGrid.Columns.Add(WidgetTheme.MakeAutoCol("City / State", "CityStateDisplay", false, 105, 165));
            _cityEndpointsGrid.Columns.Add(WidgetTheme.MakeStarCol("IPs & Domains", "EndpointsDisplay", true, 100));
            _cityEndpointsGrid.Columns.Add(WidgetTheme.MakeInfraCol("Registration", "DomainRegistrationSummary", "DomainInfraTooltip", 125, 195));
            _cityEndpointsGrid.Columns.Add(WidgetTheme.MakeInfraCol("Auth DNS (NS)", "AuthoritativeDnsSummary", "DomainInfraTooltip", 130, 205));
            _cityEndpointsGrid.Columns.Add(WidgetTheme.MakeInfraCol("Hosting & CDN", "WebHostingSummary", "DomainInfraTooltip", 140, 225));
            _cityEndpointsGrid.Columns.Add(WidgetTheme.MakeRightAutoCol("Total", "TotalDisplay", "TotalBytes", 70, 104));
            _cityEndpointsGrid.Columns.Add(WidgetTheme.MakeRightAutoCol("Calls", "CalloutsDisplay", "CalloutCount", 44, 66));
            WidgetTheme.RegisterTableColumnManager(_cityEndpointsGrid, "heatmaps.cities_ips");
            _cityEndpointsGrid.SelectionChanged += delegate
            {
                CityRowVm vm = _cityEndpointsGrid.SelectedItem as CityRowVm;
                if (vm != null && vm.Source != null)
                {
                    _selectedCityBucket = vm.Source;
                    _selectedCountryCode = vm.Source.CountryCode;
                    UpdateSelectedCityCard(vm.Source);
                    RenderWorldCountryMapCanvasOnly();
                }
            };
            _cityEndpointsGrid.MouseDoubleClick += delegate
            {
                CityRowVm vm = _cityEndpointsGrid.SelectedItem as CityRowVm;
                if (vm != null && vm.Source != null)
                {
                    FocusWorldMapOnCoordinates(vm.Source.Longitude, vm.Source.Latitude, Math.Max(_worldZoom, 6.5));
                }
            };
            _cityEndpointsGrid.PreviewMouseRightButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                SelectDataGridRowUnderMouse(_cityEndpointsGrid, e);
            };
            _cityEndpointsGrid.ContextMenu = WidgetTheme.MakeBlueTeamContextMenu();
            _cityEndpointsGrid.ContextMenuOpening += delegate(object s, ContextMenuEventArgs e)
            {
                CityRowVm vm = _cityEndpointsGrid.SelectedItem as CityRowVm;
                if (vm == null || vm.Source == null) { e.Handled = true; return; }
                PopulateCityContextMenu(_cityEndpointsGrid.ContextMenu, vm.Source);
            };
            tablesHost.Children.Add(_cityEndpointsGrid);

            SetRow(tablesHost, 2);
            rightCol.Children.Add(tablesHost);

            SetColumn(rightCol, 1);
            g.Children.Add(rightCol);
            return g;
        }

        private void RenderWorldCountryMap()
        {
            IList<HeatmapCountryBucket> list = (_latestReport != null && _latestReport.Countries != null)
                ? _latestReport.Countries
                : (IList<HeatmapCountryBucket>)new List<HeatmapCountryBucket>();

            List<CountryRowVm> rows = new List<CountryRowVm>(list.Count);
            HeatmapCountryBucket selectedBucket = null;

            for (int i = 0; i < list.Count; i++)
            {
                HeatmapCountryBucket b = list[i];
                if (b == null) continue;
                if (string.IsNullOrEmpty(_selectedCountryCode) && i == 0)
                {
                    _selectedCountryCode = b.CountryCode;
                }
                if (string.Equals(b.CountryCode, _selectedCountryCode, StringComparison.OrdinalIgnoreCase))
                {
                    selectedBucket = b;
                }
                rows.Add(new CountryRowVm
                {
                    Source = b,
                    CountryCode = b.CountryCode,
                    CountryName = b.CountryName,
                    TrustTag = b.IsBlockedJurisdiction ? "BLOCKED" : (b.IsFveyOrUs ? "FVEY" : "EXT"),
                    TotalBytes = b.TotalBytes,
                    BytesSent = b.BytesSent,
                    CalloutCount = b.CalloutCount,
                    BlockedCount = b.BlockedCount,
                    TotalDisplay = ForensicTransferStore.FormatByteSize(b.TotalBytes),
                    SentDisplay = ForensicTransferStore.FormatByteSize(b.BytesSent),
                    CalloutsDisplay = b.CalloutCount.ToString("N0", CultureInfo.InvariantCulture)
                });
            }

            if (_worldMetricByCallouts)
            {
                rows.Sort(delegate(CountryRowVm a, CountryRowVm b)
                {
                    int c = b.CalloutCount.CompareTo(a.CalloutCount);
                    return c != 0 ? c : b.TotalBytes.CompareTo(a.TotalBytes);
                });
            }
            else
            {
                rows.Sort(delegate(CountryRowVm a, CountryRowVm b)
                {
                    int c = b.TotalBytes.CompareTo(a.TotalBytes);
                    return c != 0 ? c : b.CalloutCount.CompareTo(a.CalloutCount);
                });
            }

            if (_countryGrid != null)
            {
                _countryGrid.ItemsSource = rows;
            }
            if (_rightTabCountriesBtn != null)
            {
                _rightTabCountriesBtn.Content = "Countries (" + rows.Count + ")";
            }

            RebuildCitiesTableRows();

            if (_selectedCityBucket != null)
            {
                UpdateSelectedCityCard(_selectedCityBucket);
            }
            else
            {
                if (selectedBucket == null && rows.Count > 0)
                {
                    selectedBucket = rows[0].Source;
                    _selectedCountryCode = selectedBucket.CountryCode;
                }
                UpdateSelectedCountryCard(selectedBucket);
            }
            RenderWorldCountryMapCanvasOnly();
        }

        private static Button MakeDynamicLabelPillButton(string initialText, Brush fg, Brush bg, Brush border)
        {
            Button btn = new Button
            {
                Content = initialText ?? "",
                Cursor = Cursors.Hand,
                Foreground = fg ?? WidgetTheme.BrushTextPrimary,
                Background = bg ?? WidgetTheme.BrushCardAltBg,
                BorderBrush = border ?? WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(9, 2.5, 9, 2.5),
                MinHeight = 23,
                VerticalAlignment = VerticalAlignment.Center
            };
            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "DynPillBd";
            bd.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            bd.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            bd.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(4));
            bd.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));

            FrameworkElementFactory txt = new FrameworkElementFactory(typeof(TextBlock));
            txt.SetValue(TextBlock.TextProperty, new TemplateBindingExtension(ContentControl.ContentProperty));
            txt.SetValue(TextBlock.FontFamilyProperty, WidgetTheme.FontUi);
            txt.SetValue(TextBlock.FontSizeProperty, 10.9);
            txt.SetValue(TextBlock.FontWeightProperty, FontWeights.SemiBold);
            txt.SetValue(TextBlock.ForegroundProperty, new TemplateBindingExtension(Control.ForegroundProperty));
            txt.SetValue(TextBlock.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            txt.SetValue(TextBlock.VerticalAlignmentProperty, VerticalAlignment.Center);
            txt.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            bd.AppendChild(txt);

            ControlTemplate ct = new ControlTemplate(typeof(Button));
            ct.VisualTree = bd;
            btn.Template = ct;
            return btn;
        }

        private void SetRightTableMode(bool showCities)
        {
            _showingCitiesRightTab = showCities;
            if (_countryGrid != null) _countryGrid.Visibility = showCities ? Visibility.Collapsed : Visibility.Visible;
            if (_cityEndpointsGrid != null) _cityEndpointsGrid.Visibility = showCities ? Visibility.Visible : Visibility.Collapsed;
            StyleTogglePill(_rightTabCountriesBtn, !showCities);
            StyleTogglePill(_rightTabCitiesBtn, showCities);
        }

        private void RebuildCitiesTableRows()
        {
            List<CityRowVm> cityRows = new List<CityRowVm>();
            IList<HeatmapCityEndpointBucket> allCities = (_latestReport != null && _latestReport.CityEndpoints != null)
                ? _latestReport.CityEndpoints
                : (IList<HeatmapCityEndpointBucket>)new List<HeatmapCityEndpointBucket>();

            string filterCc = !string.IsNullOrEmpty(_focusedCountryIso2) ? _focusedCountryIso2 : "";
            for (int i = 0; i < allCities.Count; i++)
            {
                HeatmapCityEndpointBucket cb = allCities[i];
                if (cb == null) continue;
                if (!string.IsNullOrEmpty(filterCc) && !string.Equals(cb.CountryCode, filterCc, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                string epDisp = !string.IsNullOrEmpty(cb.TopDomainsSummary)
                    ? (!string.IsNullOrEmpty(cb.TopIpsSummary) ? (cb.TopDomainsSummary + " · " + cb.TopIpsSummary) : cb.TopDomainsSummary)
                    : (cb.TopIpsSummary ?? "—");
                cityRows.Add(new CityRowVm
                {
                    Source = cb,
                    CountryCode = cb.CountryCode,
                    CityStateDisplay = cb.DisplayCityState,
                    EndpointsDisplay = epDisp,
                    TotalBytes = cb.TotalBytes,
                    BytesSent = cb.BytesSent,
                    CalloutCount = cb.CalloutCount,
                    TotalDisplay = ForensicTransferStore.FormatByteSize(cb.TotalBytes),
                    CalloutsDisplay = cb.CalloutCount.ToString("N0", CultureInfo.InvariantCulture)
                });
            }

            if (_worldMetricByCallouts)
            {
                cityRows.Sort(delegate(CityRowVm a, CityRowVm b)
                {
                    int c = b.CalloutCount.CompareTo(a.CalloutCount);
                    return c != 0 ? c : b.TotalBytes.CompareTo(a.TotalBytes);
                });
            }
            else
            {
                cityRows.Sort(delegate(CityRowVm a, CityRowVm b)
                {
                    int c = b.TotalBytes.CompareTo(a.TotalBytes);
                    return c != 0 ? c : b.CalloutCount.CompareTo(a.CalloutCount);
                });
            }

            if (_cityEndpointsGrid != null)
            {
                _cityEndpointsGrid.ItemsSource = cityRows;
            }
            if (_rightTabCitiesBtn != null)
            {
                _rightTabCitiesBtn.Content = !string.IsNullOrEmpty(filterCc)
                    ? string.Format("{0} Cities & IPs ({1})", filterCc, cityRows.Count)
                    : string.Format("Cities & IPs ({0})", cityRows.Count);
            }
        }

        private void UpdateSelectedCityCard(HeatmapCityEndpointBucket b)
        {
            if (_worldSelectedTitle == null || b == null) return;
            _worldSelectedTitle.Text = string.Format("📍 {0} ({1})", b.DisplayCityState, b.CountryCode);
            _worldSelectedMeta.Text = string.Format("Total: {0}  ·  ↑ {1}  ·  ↓ {2}  ·  Calls: {3:N0}  ·  ({4:0.00}°, {5:0.00}°)",
                ForensicTransferStore.FormatByteSize(b.TotalBytes),
                ForensicTransferStore.FormatByteSize(b.BytesSent),
                ForensicTransferStore.FormatByteSize(b.BytesReceived),
                b.CalloutCount,
                b.Latitude,
                b.Longitude);

            StringBuilder sb = new StringBuilder();
            sb.AppendFormat("IPs ({0}): {1}", b.UniqueIpsCount, !string.IsNullOrEmpty(b.TopIpsSummary) ? b.TopIpsSummary : "—");
            if (!string.IsNullOrEmpty(b.TopDomainsSummary))
            {
                sb.AppendLine().AppendFormat("Domains ({0}): {1}", b.UniqueDomainsCount, b.TopDomainsSummary);
            }
            if (!string.IsNullOrEmpty(b.TopActorsSummary))
            {
                sb.AppendLine().Append("Processes / Services: ").Append(b.TopActorsSummary);
            }
            sb.AppendLine().AppendFormat("1. Reg: {0}  |  2. NS: {1}  |  3. Host: {2}",
                b.DomainRegistrationSummary, b.AuthoritativeDnsSummary, b.WebHostingSummary);
            _worldSelectedDetails.Text = sb.ToString();
        }

        private void UpdateSelectedCountryCard(HeatmapCountryBucket b)
        {
            if (_worldSelectedTitle == null) return;
            if (b == null)
            {
                if (_worldSelectedFlagHost != null)
                {
                    _worldSelectedFlagHost.Child = null;
                    _worldSelectedFlagHost.Visibility = Visibility.Collapsed;
                }
                _worldSelectedTitle.Text = "No External Sovereign Callouts in Window";
                _worldSelectedMeta.Text = "0 external countries observed (measured data: 0 B)";
                _worldSelectedDetails.Text = "All observed traffic in this timeframe stayed on loopback or local LAN, or no sessions matched the filter.";
                return;
            }

            if (_worldSelectedFlagHost != null)
            {
                _worldSelectedFlagHost.Child = CountryFlagDrawingRenderer.CreateFlagElement(b.CountryCode, 40, 27);
                _worldSelectedFlagHost.Visibility = Visibility.Visible;
            }

            string trust = b.IsBlockedJurisdiction ? "BLOCKED JURISDICTION" : (b.IsFveyOrUs ? "FVEY / ALLIED" : "NON-FVEY EXTERNAL");
            string fullCountry = CountryCatalog.GetCleanFullCountryName(b.CountryCode, b.CountryName);
            _worldSelectedTitle.Text = string.Format("{0} ({1})  ·  {2}", fullCountry, b.CountryCode, trust);
            _worldSelectedMeta.Text = string.Format("Total: {0}  ·  ↑ {1}  ·  ↓ {2}  ·  Calls: {3:N0} (Blk: {4})",
                ForensicTransferStore.FormatByteSize(b.TotalBytes),
                ForensicTransferStore.FormatByteSize(b.BytesSent),
                ForensicTransferStore.FormatByteSize(b.BytesReceived),
                b.CalloutCount,
                b.BlockedCount);

            StringBuilder sb = new StringBuilder();
            sb.AppendFormat("Unique IPs: {0}   ·   Unique Domains: {1}", b.UniqueIpsCount, b.UniqueDomainsCount);
            if (!string.IsNullOrEmpty(b.TopDestinationsSummary))
            {
                sb.AppendLine();
                sb.Append("Top Endpoints: ").Append(b.TopDestinationsSummary);
                int comma = b.TopDestinationsSummary.IndexOf(',');
                string leadTok = (comma >= 0 ? b.TopDestinationsSummary.Substring(0, comma) : b.TopDestinationsSummary).Trim();
                int paren = leadTok.IndexOf('(');
                if (paren > 0) leadTok = leadTok.Substring(0, paren).Trim();
                string leadDom = DomainInfrastructureResolver.SanitizeDomainHostname(leadTok);
                string leadIp = DomainInfrastructureResolver.SanitizeIpLiteral(leadTok);
                if (!string.IsNullOrEmpty(leadDom) || !string.IsNullOrEmpty(leadIp))
                {
                    DomainInfrastructureProfile leadProf = DomainInfrastructureResolver.GetFastOrQueueAsync(leadDom, leadIp);
                    sb.AppendLine().AppendFormat("Infra ({0}): Reg [{1}] · NS [{2}] · Host [{3}]",
                        !string.IsNullOrEmpty(leadDom) ? leadDom : leadIp,
                        leadProf.RegistrationSummary,
                        leadProf.AuthoritativeDnsSummary,
                        leadProf.WebHostingSummary);
                }
            }
            if (!string.IsNullOrEmpty(b.TopActorsSummary))
            {
                sb.AppendLine();
                sb.Append("Top Actors: ").Append(b.TopActorsSummary);
            }
            _worldSelectedDetails.Text = sb.ToString();
        }

        private void OnWorldMapMouseWheel(object sender, MouseWheelEventArgs e)
        {
            if (_worldMapCanvas == null) return;
            e.Handled = true;
            double factor = e.Delta > 0 ? 1.28 : (1.0 / 1.28);
            ZoomWorldMapByFactor(factor, e.GetPosition(_worldMapCanvas));
        }

        private void OnWorldMapMouseDown(object sender, MouseButtonEventArgs e)
        {
            if (_worldMapCanvas == null || _worldZoom <= 1.01) return;
            _isPanningWorld = true;
            _worldDragMoved = false;
            _worldPanStartMouse = e.GetPosition(_worldMapCanvas);
            _worldPanStartX = _worldPanX;
            _worldPanStartY = _worldPanY;
            _worldMapCanvas.CaptureMouse();
        }

        private void OnWorldMapMouseMove(object sender, MouseEventArgs e)
        {
            if (!_isPanningWorld || _worldMapCanvas == null) return;
            Point cur = e.GetPosition(_worldMapCanvas);
            double dx = cur.X - _worldPanStartMouse.X;
            double dy = cur.Y - _worldPanStartMouse.Y;
            if (!_worldDragMoved && (Math.Abs(dx) > 4.0 || Math.Abs(dy) > 4.0))
            {
                _worldDragMoved = true;
            }
            if (_worldDragMoved)
            {
                _worldPanX = _worldPanStartX + dx;
                _worldPanY = _worldPanStartY + dy;
                ClampWorldPan(_worldMapCanvas.ActualWidth, _worldMapCanvas.ActualHeight);
                RenderWorldCountryMapCanvasOnly();
            }
        }

        private void OnWorldMapMouseUp(object sender, MouseButtonEventArgs e)
        {
            if (!_isPanningWorld) return;
            _isPanningWorld = false;
            if (_worldMapCanvas != null && _worldMapCanvas.IsMouseCaptured)
            {
                _worldMapCanvas.ReleaseMouseCapture();
            }
        }

        public void ResetWorldMapView()
        {
            _worldZoom = 1.0;
            _worldPanX = 0.0;
            _worldPanY = 0.0;
            _focusedCountryIso2 = "";
            _selectedCityBucket = null;
            if (_heatmapWorldGlobe != null)
            {
                _heatmapWorldGlobe.ResetOrientation();
            }
            if (_worldZoomReadout != null) _worldZoomReadout.Text = "1.0x";
            StyleTogglePill(_worldBackResetBtn, false);
            RebuildCitiesTableRows();
            SetRightTableMode(false);
            RenderWorldCountryMapCanvasOnly();
        }

        public void DrillIntoCountryOnMap(string iso2, HeatmapCountryBucket bucketOptional)
        {
            if (string.IsNullOrWhiteSpace(iso2)) return;
            string cc = iso2.Trim().ToUpperInvariant();
            _selectedCountryCode = cc;
            _focusedCountryIso2 = cc;
            _selectedCityBucket = null;

            HeatmapCountryBucket b = bucketOptional;
            if (b == null && _latestReport != null && _latestReport.Countries != null)
            {
                for (int i = 0; i < _latestReport.Countries.Count; i++)
                {
                    if (string.Equals(_latestReport.Countries[i].CountryCode, cc, StringComparison.OrdinalIgnoreCase))
                    {
                        b = _latestReport.Countries[i];
                        break;
                    }
                }
            }

            if (b != null)
            {
                UpdateSelectedCountryCard(b);
            }
            else
            {
                WorldCountryFeature wf;
                string cName = (_worldAtlas != null && _worldAtlas.TryGetFeature(cc, out wf)) ? wf.Name : cc;
                int cityHits = 0;
                int cityCalls = 0;
                long cityBytes = 0;
                if (_latestReport != null && _latestReport.CityEndpoints != null)
                {
                    for (int i = 0; i < _latestReport.CityEndpoints.Count; i++)
                    {
                        HeatmapCityEndpointBucket cb = _latestReport.CityEndpoints[i];
                        if (cb != null && string.Equals(cb.CountryCode, cc, StringComparison.OrdinalIgnoreCase))
                        {
                            cityHits++;
                            cityCalls += cb.CalloutCount;
                            cityBytes += cb.TotalBytes;
                        }
                    }
                }
                if (_worldSelectedTitle != null)
                {
                    _worldSelectedTitle.Text = cityHits > 0
                        ? string.Format("{0} ({1})  ·  {2} City Endpoint{3}", cName, cc, cityHits, cityHits == 1 ? "" : "s")
                        : string.Format("{0} ({1})  ·  0 Observed Callouts", cName, cc);
                }
                if (_worldSelectedMeta != null)
                {
                    _worldSelectedMeta.Text = string.Format("Total: {0}  ·  Calls: {1:N0}",
                        ForensicTransferStore.FormatByteSize(cityBytes), cityCalls);
                }
                if (_worldSelectedDetails != null)
                {
                    _worldSelectedDetails.Text = cityHits > 0
                        ? string.Format("Zoomed into {0} — click any city pin on the map or row below to inspect observed IPs & domains.", cName)
                        : string.Format("Zoomed into {0} — states/provinces/prefectures and cities shown with 0 measured callouts in this window.", cName);
                }
            }

            FocusWorldMapOnCountryBounds(cc);
            RebuildCitiesTableRows();

            // Auto-switch right table to Cities & IPs if this country has observed city endpoints
            bool hasCountryCities = false;
            if (_latestReport != null && _latestReport.CityEndpoints != null)
            {
                for (int i = 0; i < _latestReport.CityEndpoints.Count; i++)
                {
                    if (string.Equals(_latestReport.CityEndpoints[i].CountryCode, cc, StringComparison.OrdinalIgnoreCase))
                    {
                        hasCountryCities = true;
                        break;
                    }
                }
            }
            if (hasCountryCities)
            {
                SetRightTableMode(true);
            }
        }

        public void FocusWorldMapOnCountryBounds(string iso2)
        {
            if (_heatmapWorldGlobe != null && !string.IsNullOrWhiteSpace(iso2))
            {
                _worldZoom = 2.4;
                _heatmapWorldGlobe.SetZoom(2.4);
                _heatmapWorldGlobe.SelectCountryForInspection(iso2, true);
                return;
            }
        }

        public void FocusWorldMapOnCoordinates(double lon, double lat, double targetZoom)
        {
            _worldZoom = Math.Max(1.0, Math.Min(14.0, targetZoom));
            if (_heatmapWorldGlobe != null)
            {
                _heatmapWorldGlobe.FocusOnCoordinates(lon, lat, Math.Min(8.0, Math.Max(1.5, targetZoom * 0.55)));
            }
        }

        public void FocusWorldMapOnCountry(string iso2, double targetZoom)
        {
            Point lonLat = ResolveCountryCentroidWithAtlas(iso2, 0);
            FocusWorldMapOnCoordinates(lonLat.X, lonLat.Y, targetZoom);
        }

        private void ZoomWorldMapByFactor(double factor, Point? anchorOptional)
        {
            if (_worldMapCanvas == null) return;
            double w = _worldMapCanvas.ActualWidth;
            double h = _worldMapCanvas.ActualHeight;
            if (w < 40 || h < 40) return;

            double oldZoom = _worldZoom;
            double newZoom = Math.Max(1.0, Math.Min(24.0, oldZoom * factor));
            if (Math.Abs(newZoom - oldZoom) < 0.001) return;

            Point anchor = anchorOptional.HasValue ? anchorOptional.Value : new Point(w * 0.5, h * 0.5);
            double baseX = (anchor.X - _worldPanX) / oldZoom;
            double baseY = (anchor.Y - _worldPanY) / oldZoom;

            _worldZoom = newZoom;
            if (_worldZoom <= 1.02)
            {
                _worldZoom = 1.0;
                _worldPanX = 0.0;
                _worldPanY = 0.0;
                _focusedCountryIso2 = "";
                RebuildCitiesTableRows();
            }
            else
            {
                _worldPanX = anchor.X - baseX * _worldZoom;
                _worldPanY = anchor.Y - baseY * _worldZoom;
                ClampWorldPan(w, h);
            }

            if (_worldZoomReadout != null) _worldZoomReadout.Text = _worldZoom.ToString("0.0", CultureInfo.InvariantCulture) + "x";
            StyleTogglePill(_worldBackResetBtn, _worldZoom > 1.05);
            RenderWorldCountryMapCanvasOnly();
        }

        private void ClampWorldPan(double w, double h)
        {
            if (_worldZoom <= 1.01)
            {
                _worldPanX = 0.0;
                _worldPanY = 0.0;
                return;
            }
            double minX = w - w * _worldZoom - 40.0;
            double maxX = 40.0;
            double minY = h - h * _worldZoom - 40.0;
            double maxY = 40.0;
            if (_worldPanX < minX) _worldPanX = minX;
            if (_worldPanX > maxX) _worldPanX = maxX;
            if (_worldPanY < minY) _worldPanY = minY;
            if (_worldPanY > maxY) _worldPanY = maxY;
        }

        // Official Natural Earth I pseudo-cylindrical cartographic projection (Tom Patterson / Bernhard Jenny, Public Domain)
        private static void NaturalEarthRaw(double lonDeg, double latDeg, out double nx, out double ny)
        {
            double lonC = Math.Max(-180.0, Math.Min(180.0, lonDeg));
            double latC = Math.Max(-60.0, Math.Min(84.0, latDeg));
            double lam = lonC * (Math.PI / 180.0);
            double phi = latC * (Math.PI / 180.0);
            double phi2 = phi * phi;
            double phi4 = phi2 * phi2;

            double l = 0.870700 - 0.131979 * phi2 - 0.013791 * phi4 + 0.003971 * phi4 * phi2 - 0.001529 * phi4 * phi4;
            double d = phi * (1.007226 + 0.015085 * phi2 - 0.044475 * phi4 + 0.028874 * phi4 * phi2 - 0.005916 * phi4 * phi4);
            nx = lam * l;
            ny = -d;
        }

        private static Point ProjectNaturalEarthBase(double lonDeg, double latDeg, double canvasW, double canvasH)
        {
            // Natural Earth projection bounds for lon [-180..+180], lat [-58..+84]
            const double minNx = -2.7354;
            const double maxNx = 2.7354;
            const double minNy = -1.404; // +84 deg N
            const double maxNy = 1.006;  // -58 deg S
            const double spanX = maxNx - minNx;
            const double spanY = maxNy - minNy;

            double padX = 14.0;
            double padTop = 10.0;
            double padBottom = 34.0; // leave breathing room for bottom-left zoom/attribution pill
            double availW = Math.Max(40.0, canvasW - padX * 2.0);
            double availH = Math.Max(40.0, canvasH - padTop - padBottom);

            double scale = Math.Min(availW / spanX, availH / spanY);
            double drawnW = spanX * scale;
            double drawnH = spanY * scale;
            double offX = padX + (availW - drawnW) * 0.5;
            double offY = padTop + (availH - drawnH) * 0.5;

            double nx, ny;
            NaturalEarthRaw(lonDeg, latDeg, out nx, out ny);
            return new Point(offX + (nx - minNx) * scale, offY + (ny - minNy) * scale);
        }

        private Point ProjectWorldPoint(double lonDeg, double latDeg, double canvasW, double canvasH)
        {
            Point b = ProjectNaturalEarthBase(lonDeg, latDeg, canvasW, canvasH);
            return new Point(b.X * _worldZoom + _worldPanX, b.Y * _worldZoom + _worldPanY);
        }

        private Point ResolveCountryCentroidWithAtlas(string cc, int indexFallback)
        {
            WorldCountryFeature feat;
            if (_worldAtlas != null && _worldAtlas.TryGetFeature(cc, out feat))
            {
                if (Math.Abs(feat.LabelLon) > 0.01 || Math.Abs(feat.LabelLat) > 0.01)
                {
                    return new Point(feat.LabelLon, feat.LabelLat);
                }
            }
            return ResolveCountryCentroid(cc, indexFallback);
        }

        private void RenderWorldCountryMapCanvasOnly()
        {
            if (_heatmapWorldGlobe == null) return;

            if (_latestReport != null && _latestReport.HasHostOrigin)
            {
                _heatmapWorldGlobe.SetHostOrigin(true, _latestReport.HostOriginLongitude, _latestReport.HostOriginLatitude, _latestReport.HostOriginLabel);
            }
            else if (_hasSnapshotHostOrigin)
            {
                _heatmapWorldGlobe.SetHostOrigin(true, _snapshotHostOriginLon, _snapshotHostOriginLat, _snapshotHostOriginLabel);
            }
            else
            {
                _heatmapWorldGlobe.SetHostOrigin(false, 0.0, 0.0, "");
            }

            Dictionary<string, GlobeCountryMetric> metrics = new Dictionary<string, GlobeCountryMetric>(StringComparer.OrdinalIgnoreCase);
            List<GlobeConnectionPoint> points = new List<GlobeConnectionPoint>();
            HashSet<string> countriesWithCityPin = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            double maxMetric = 1.0;
            if (_latestReport != null && _latestReport.Countries != null)
            {
                for (int i = 0; i < _latestReport.Countries.Count; i++)
                {
                    HeatmapCountryBucket cb = _latestReport.Countries[i];
                    if (cb == null || string.IsNullOrEmpty(cb.CountryCode)) continue;
                    double m = _worldMetricByCallouts
                        ? (double)cb.CalloutCount
                        : (double)Math.Max(cb.TotalBytes, (long)cb.CalloutCount * 64L);
                    if (m > maxMetric) maxMetric = m;

                    bool isLogged = !cb.IsBlockedJurisdiction && !cb.IsFveyOrUs;
                    metrics[cb.CountryCode] = new GlobeCountryMetric
                    {
                        Iso2 = cb.CountryCode,
                        CountryName = !string.IsNullOrEmpty(cb.CountryName) ? cb.CountryName : cb.CountryCode,
                        AllowedCount = (!cb.IsBlockedJurisdiction && cb.IsFveyOrUs) ? cb.CalloutCount : 0,
                        LoggedCount = isLogged ? cb.CalloutCount : 0,
                        BlockedCount = cb.BlockedCount,
                        TotalCallouts = cb.CalloutCount,
                        TotalBytes = cb.TotalBytes,
                        IsBlockedJurisdiction = cb.IsBlockedJurisdiction,
                        SourceBucket = cb
                    };
                }
            }

            if (_latestReport != null && _latestReport.CityEndpoints != null)
            {
                for (int i = 0; i < _latestReport.CityEndpoints.Count; i++)
                {
                    HeatmapCityEndpointBucket cityB = _latestReport.CityEndpoints[i];
                    if (cityB == null || string.IsNullOrEmpty(cityB.CountryCode) || (cityB.TotalBytes <= 0 && cityB.CalloutCount <= 0))
                        continue;

                    countriesWithCityPin.Add(cityB.CountryCode);
                    string leadDom = FirstTokenFromSummary(cityB.TopDomainsSummary);
                    int pDomIdx = leadDom.IndexOf('(');
                    if (pDomIdx > 0) leadDom = leadDom.Substring(0, pDomIdx).Trim();
                    string leadIp = FirstTokenFromSummary(cityB.TopIpsSummary);
                    int pIpIdx = leadIp.IndexOf('(');
                    if (pIpIdx > 0) leadIp = leadIp.Substring(0, pIpIdx).Trim();

                    HeatmapActorRef topAct = (cityB.TopActorRefs != null && cityB.TopActorRefs.Count > 0) ? cityB.TopActorRefs[0] : null;
                    bool isLog = !cityB.IsBlockedJurisdiction && !CountryCatalog.IsTrustedUsOrFveyCountry(cityB.CountryCode);

                    points.Add(new GlobeConnectionPoint
                    {
                        Id = string.Format(CultureInfo.InvariantCulture, "CITY|{0}|{1}|{2}|{3}", cityB.CountryCode, cityB.City ?? "", cityB.Region ?? "", i),
                        Domain = leadDom,
                        RemoteIp = leadIp,
                        RemotePort = 0,
                        Protocol = "IP",
                        Verdict = cityB.IsBlockedJurisdiction ? "BLOCKED" : (isLog ? "LOGGED (NON-FVEY)" : "ALLOWED"),
                        IsBlocked = cityB.IsBlockedJurisdiction,
                        IsLogged = isLog,
                        Pid = topAct != null ? topAct.SamplePid : 0,
                        ProcessName = topAct != null ? topAct.DisplayName : FirstTokenFromSummary(cityB.TopActorsSummary),
                        ExecutablePath = topAct != null ? topAct.ExecutablePath : "",
                        CountryCode = cityB.CountryCode,
                        CountryName = !string.IsNullOrEmpty(cityB.CountryName) ? cityB.CountryName : cityB.CountryCode,
                        City = cityB.City ?? "",
                        Region = cityB.Region ?? "",
                        Longitude = cityB.Longitude,
                        Latitude = cityB.Latitude,
                        TotalBytes = cityB.TotalBytes,
                        CalloutCount = cityB.CalloutCount
                    });
                }
            }

            // Ensure any country bucket without a city GeoIP bucket still gets an inspectable connection pin at its atlas centroid
            if (_latestReport != null && _latestReport.Countries != null)
            {
                for (int i = 0; i < _latestReport.Countries.Count; i++)
                {
                    HeatmapCountryBucket cb = _latestReport.Countries[i];
                    if (cb == null || string.IsNullOrEmpty(cb.CountryCode) || countriesWithCityPin.Contains(cb.CountryCode)) continue;
                    if (cb.TotalBytes <= 0 && cb.CalloutCount <= 0) continue;

                    Point cent = ResolveCountryCentroidWithAtlas(cb.CountryCode, i);
                    string leadTok = FirstTokenFromSummary(cb.TopDestinationsSummary);
                    int pIdx = leadTok.IndexOf('(');
                    if (pIdx > 0) leadTok = leadTok.Substring(0, pIdx).Trim();
                    string dom = DomainInfrastructureResolver.SanitizeDomainHostname(leadTok);
                    string ip = DomainInfrastructureResolver.SanitizeIpLiteral(leadTok);
                    HeatmapActorRef topAct = (cb.TopActorRefs != null && cb.TopActorRefs.Count > 0) ? cb.TopActorRefs[0] : null;
                    bool isLog = !cb.IsBlockedJurisdiction && !cb.IsFveyOrUs;

                    double pinLon = cent.X;
                    double pinLat = cent.Y;
                    string pinCity = "";
                    string pinRegion = "";
                    bool isCentroidFb = true;
                    GeoCityLookupResult fbGeo;
                    string fbCs;
                    if (DomainInfrastructureResolver.TryResolveEndpointGeoCity(dom, ip, out fbGeo, out fbCs) &&
                        (Math.Abs(fbGeo.Longitude) > 0.01 || Math.Abs(fbGeo.Latitude) > 0.01) &&
                        (string.IsNullOrEmpty(fbGeo.CountryCode) || string.Equals(fbGeo.CountryCode, cb.CountryCode, StringComparison.OrdinalIgnoreCase)))
                    {
                        pinLon = fbGeo.Longitude;
                        pinLat = fbGeo.Latitude;
                        pinCity = fbGeo.City ?? "";
                        pinRegion = fbGeo.Region ?? "";
                        isCentroidFb = false;
                    }

                    points.Add(new GlobeConnectionPoint
                    {
                        Id = "CC|" + cb.CountryCode,
                        Domain = dom ?? "",
                        RemoteIp = ip ?? "",
                        RemotePort = 0,
                        Protocol = "IP",
                        Verdict = cb.IsBlockedJurisdiction ? "BLOCKED" : (isLog ? "LOGGED (NON-FVEY)" : "ALLOWED"),
                        IsBlocked = cb.IsBlockedJurisdiction,
                        IsLogged = isLog,
                        Pid = topAct != null ? topAct.SamplePid : 0,
                        ProcessName = topAct != null ? topAct.DisplayName : FirstTokenFromSummary(cb.TopActorsSummary),
                        ExecutablePath = topAct != null ? topAct.ExecutablePath : "",
                        CountryCode = cb.CountryCode,
                        CountryName = !string.IsNullOrEmpty(cb.CountryName) ? cb.CountryName : cb.CountryCode,
                        City = pinCity,
                        Region = pinRegion,
                        Longitude = pinLon,
                        Latitude = pinLat,
                        IsCountryCentroidFallback = isCentroidFb,
                        TotalBytes = cb.TotalBytes,
                        CalloutCount = cb.CalloutCount
                    });
                }
            }

            _heatmapWorldGlobe.SetGlobeData(metrics, points, true, maxMetric);
        }

        public void OnDomainInfrastructureCacheUpdated()
        {
            if (_heatmapWorldGlobe != null && IsVisible)
            {
                _heatmapWorldGlobe.RefreshInfrastructureLabels();
            }
            if (_cityEndpointsGrid != null && IsVisible)
            {
                try { _cityEndpointsGrid.Items.Refresh(); } catch { }
            }
        }

        private static string FirstTokenFromSummary(string summary)
        {
            if (string.IsNullOrWhiteSpace(summary)) return "";
            int comma = summary.IndexOf(',');
            return (comma > 0 ? summary.Substring(0, comma) : summary).Trim();
        }

        private static string BuildCityTooltip(HeatmapCityEndpointBucket b)
        {
            if (b == null) return "";
            StringBuilder sb = new StringBuilder();
            sb.AppendFormat("{0} ({1})  [{2:0.00}°, {3:0.00}°]", b.DisplayCityState, b.CountryCode, b.Latitude, b.Longitude);
            sb.AppendLine();
            sb.AppendFormat("Total: {0}  (↑ {1} / ↓ {2})  ·  Calls: {3:N0} (Blk: {4})",
                ForensicTransferStore.FormatByteSize(b.TotalBytes),
                ForensicTransferStore.FormatByteSize(b.BytesSent),
                ForensicTransferStore.FormatByteSize(b.BytesReceived),
                b.CalloutCount,
                b.BlockedCount);
            if (!string.IsNullOrEmpty(b.TopIpsSummary))
            {
                sb.AppendLine().Append("IPs: ").Append(b.TopIpsSummary);
            }
            if (!string.IsNullOrEmpty(b.TopDomainsSummary))
            {
                sb.AppendLine().Append("Domains: ").Append(b.TopDomainsSummary);
            }
            if (!string.IsNullOrEmpty(b.TopActorsSummary))
            {
                sb.AppendLine().Append("Processes/Services: ").Append(b.TopActorsSummary);
            }
            sb.AppendLine().Append("Right-click to analyze initiating process flow in Network Traffic Analysis");
            return sb.ToString();
        }

        private static string BuildCountryTooltip(HeatmapCountryBucket b)
        {
            if (b == null) return "";
            StringBuilder sb = new StringBuilder();
            sb.AppendFormat("{0} ({1}) — {2}",
                b.CountryName,
                b.CountryCode,
                b.IsBlockedJurisdiction ? "Blocked Jurisdiction" : (b.IsFveyOrUs ? "FVEY / Allied" : "Non-FVEY External"));
            sb.AppendLine();
            sb.AppendFormat("Total Data: {0}  (↑ {1}  /  ↓ {2})",
                ForensicTransferStore.FormatByteSize(b.TotalBytes),
                ForensicTransferStore.FormatByteSize(b.BytesSent),
                ForensicTransferStore.FormatByteSize(b.BytesReceived));
            sb.AppendLine();
            sb.AppendFormat("Callouts: {0:N0}  ·  Blocked: {1:N0}  ·  Unique IPs: {2}  ·  Domains: {3}",
                b.CalloutCount, b.BlockedCount, b.UniqueIpsCount, b.UniqueDomainsCount);
            if (!string.IsNullOrEmpty(b.TopDestinationsSummary))
            {
                sb.AppendLine().Append("Top Endpoints: ").Append(b.TopDestinationsSummary);
            }
            if (!string.IsNullOrEmpty(b.TopActorsSummary))
            {
                sb.AppendLine().Append("Top Actors: ").Append(b.TopActorsSummary);
            }
            sb.AppendLine().Append("Right-click to analyze initiating process flow in Network Traffic Analysis");
            return sb.ToString();
        }

        // ====================================================================
        // RIGHT-CLICK CONTEXT MENUS & CROSS-MAP FORENSIC PIVOTING (v1.8.1)
        // ====================================================================
        private static void SelectDataGridRowUnderMouse(DataGrid grid, MouseButtonEventArgs e)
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
                row.IsSelected = true;
                grid.SelectedItem = row.Item;
            }
        }

        private static string FormatActorProcessDisplay(HeatmapActorRef ar)
        {
            if (ar == null) return "";
            string proc = !string.IsNullOrEmpty(ar.ProcessName) ? ar.ProcessName : (ar.DisplayName ?? "");
            if (ar.IsService && !string.IsNullOrEmpty(ar.ServiceName) &&
                !string.Equals(ar.ServiceName, "svchost", StringComparison.OrdinalIgnoreCase) &&
                proc.IndexOf('[' ) < 0)
            {
                return proc + " [" + ar.ServiceName + "]";
            }
            return proc;
        }

        private static string FormatActorProcessDisplay(HeatmapActorBucket actor)
        {
            if (actor == null) return "";
            string proc = !string.IsNullOrEmpty(actor.ProcessName) ? actor.ProcessName : (actor.DisplayName ?? "");
            if (actor.IsService && !string.IsNullOrEmpty(actor.ServiceName) &&
                !string.Equals(actor.ServiceName, "svchost", StringComparison.OrdinalIgnoreCase) &&
                proc.IndexOf('[') < 0)
            {
                return proc + " [" + actor.ServiceName + "]";
            }
            return proc;
        }

        private static string FormatActorProcessDisplay(HeatmapBlueTeamRow row)
        {
            if (row == null) return "";
            string proc = !string.IsNullOrEmpty(row.ProcessName) ? row.ProcessName : (row.ActorDisplay ?? "");
            if (row.IsService && !string.IsNullOrEmpty(row.ServiceName) &&
                !string.Equals(row.ServiceName, "svchost", StringComparison.OrdinalIgnoreCase) &&
                proc.IndexOf('[') < 0)
            {
                return proc + " [" + row.ServiceName + "]";
            }
            return proc;
        }

        public static string ResolveActorFilterToken(HeatmapActorBucket actor)
        {
            if (actor == null) return "";
            if (actor.IsService && !string.IsNullOrEmpty(actor.ServiceName) &&
                !string.Equals(actor.ServiceName, "svchost", StringComparison.OrdinalIgnoreCase))
            {
                return actor.ServiceName;
            }
            return !string.IsNullOrEmpty(actor.ProcessName) ? actor.ProcessName : (actor.DisplayName ?? "");
        }

        public static string ResolveActorFilterToken(HeatmapBlueTeamRow row)
        {
            if (row == null) return "";
            if (row.IsService && !string.IsNullOrEmpty(row.ServiceName) &&
                !string.Equals(row.ServiceName, "svchost", StringComparison.OrdinalIgnoreCase))
            {
                return row.ServiceName;
            }
            return !string.IsNullOrEmpty(row.ProcessName) ? row.ProcessName : (row.ActorDisplay ?? "");
        }

        public void OpenHeatmapModeWithOptionalFilter(int targetModeIndex, string filterToken, string label, string countryIsoOptional)
        {
            if (targetModeIndex < 0) targetModeIndex = 0;
            if (targetModeIndex > 3) targetModeIndex = 3;

            if (!string.IsNullOrWhiteSpace(filterToken))
            {
                SendActorTokenToHeatmapMode(filterToken, label, targetModeIndex);
            }
            else
            {
                SelectHeatmapMode(targetModeIndex);
                ExecuteQueryNow();
            }

            if (targetModeIndex == 0 && !string.IsNullOrWhiteSpace(countryIsoOptional) && countryIsoOptional.Trim().Length == 2)
            {
                string iso = countryIsoOptional.Trim().ToUpperInvariant();
                if (iso != "--" && iso != "LAN")
                {
                    DrillIntoCountryOnMap(iso, null);
                }
            }
        }

        public void SendActorToHeatmapMode(HeatmapActorBucket actor, int targetModeIndex)
        {
            if (actor == null) return;
            SendActorTokenToHeatmapMode(ResolveActorFilterToken(actor), actor.DisplayName, targetModeIndex);
        }

        public void SendActorTokenToHeatmapMode(string filterToken, string actorLabel, int targetModeIndex)
        {
            if (string.IsNullOrWhiteSpace(filterToken)) return;
            if (targetModeIndex < 0) targetModeIndex = 0;
            if (targetModeIndex > 3) targetModeIndex = 3;

            if (_searchFilterBox != null)
            {
                _searchFilterBox.Text = filterToken.Trim();
            }

            if (targetModeIndex == 0)
            {
                _worldZoom = 1.0;
                _worldPanX = 0.0;
                _worldPanY = 0.0;
                _focusedCountryIso2 = "";
                _selectedCountryCode = "";
                _selectedCityBucket = null;
                if (_worldZoomReadout != null) _worldZoomReadout.Text = "1.0x";
                StyleTogglePill(_worldBackResetBtn, false);
                SetRightTableMode(false);
            }

            SelectHeatmapMode(targetModeIndex);
            ExecuteQueryNow();

            string modeName = targetModeIndex == 0 ? "World Map"
                : (targetModeIndex == 1 ? "Calendar & Hourly Usage"
                : (targetModeIndex == 2 ? "Services & Processes" : "Blue-Team Exposure Matrix"));
            if (_setFooterNotice != null)
            {
                _setFooterNotice(string.Format("Filtered {0} to {1} — click Reset to show all traffic.",
                    modeName,
                    !string.IsNullOrEmpty(actorLabel) ? actorLabel : filterToken));
            }
        }

        private void PivotActorRefToTrafficAnalysis(HeatmapActorRef ar, string contextLabel)
        {
            if (ar == null || _pivotToProcessGraph == null) return;
            string disp = FormatActorProcessDisplay(ar);
            if (_setFooterNotice != null && !string.IsNullOrEmpty(contextLabel))
            {
                _setFooterNotice("Opening full process flow for " + ar.DisplayName + " (" + contextLabel + ")...");
            }
            _pivotToProcessGraph(ar.SamplePid, disp, ar.ExecutablePath ?? "");
        }

        private void PivotFallbackSummaryToTrafficAnalysis(string fallbackSummary, string contextLabel)
        {
            if (_pivotToProcessGraph == null) return;
            string first = FirstTokenFromSummary(fallbackSummary);
            if (string.IsNullOrWhiteSpace(first)) return;
            if (_setFooterNotice != null && !string.IsNullOrEmpty(contextLabel))
            {
                _setFooterNotice("Opening full process flow for " + first + " (" + contextLabel + ")...");
            }
            _pivotToProcessGraph(0, first, "");
        }

        private void AddAnalyzeTrafficMenuItems(ContextMenu cm, IList<HeatmapActorRef> actorRefs, string fallbackSummary, string contextLabel)
        {
            if (cm == null) return;
            int added = 0;
            if (actorRefs != null && actorRefs.Count > 0)
            {
                int maxItems = Math.Min(3, actorRefs.Count);
                for (int i = 0; i < maxItems; i++)
                {
                    HeatmapActorRef ar = actorRefs[i];
                    if (ar == null || string.IsNullOrEmpty(ar.DisplayName)) continue;
                    string pidSuffix = ar.SamplePid > 0 ? (" (PID " + ar.SamplePid + ")") : "";
                    string prefix = (i == 0) ? "❖ Analyze Traffic & Process Flow: " : "❖ Analyze Process Flow: ";
                    HeatmapActorRef capRef = ar;
                    string capCtx = contextLabel;
                    cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                        prefix + ar.DisplayName + pidSuffix,
                        i == 0 ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCyan,
                        true,
                        delegate { PivotActorRefToTrafficAnalysis(capRef, capCtx); }));
                    added++;
                }
            }
            if (added == 0)
            {
                string first = FirstTokenFromSummary(fallbackSummary);
                if (!string.IsNullOrEmpty(first))
                {
                    string capFb = fallbackSummary;
                    string capCtx = contextLabel;
                    cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                        "❖ Analyze Traffic & Process Flow: " + first,
                        WidgetTheme.BrushEmerald,
                        true,
                        delegate { PivotFallbackSummaryToTrafficAnalysis(capFb, capCtx); }));
                }
                else
                {
                    MenuItem none = WidgetTheme.MakeBlueTeamMenuItem(
                        "No initiating process telemetry recorded for this item",
                        WidgetTheme.BrushTextMuted,
                        false,
                        null);
                    none.IsEnabled = false;
                    cm.Items.Add(none);
                }
            }
        }

        private void FilterHeatmapsToDayOrHour(string dateKey, int hourOptional)
        {
            DateTime dt;
            if (string.IsNullOrEmpty(dateKey) ||
                !DateTime.TryParseExact(dateKey, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out dt))
            {
                return;
            }

            UserDisplaySettings disp = UserDisplaySettings.Current;
            string fmt = string.IsNullOrEmpty(disp.DateFormatPattern) ? UserDisplaySettings.DefaultDateFormatPattern : disp.DateFormatPattern;
            string dateStr = dt.ToString(fmt, CultureInfo.InvariantCulture);

            _activeWindowPreset = "";
            WidgetTheme.SyncForensicsTimeframePresets(_windowPresetBtns, "");

            _fromDateBox.Text = dateStr;
            _toDateBox.Text = dateStr;
            if (hourOptional >= 0 && hourOptional <= 23)
            {
                _fromTimeBox.Text = string.Format("{0:00}:00:00", hourOptional);
                _toTimeBox.Text = string.Format("{0:00}:59:59", hourOptional);
            }
            else
            {
                _fromTimeBox.Text = "00:00:00";
                _toTimeBox.Text = "23:59:59";
            }

            ExecuteQueryNow();
            if (_setFooterNotice != null)
            {
                string span = (hourOptional >= 0 && hourOptional <= 23)
                    ? string.Format("{0} {1:00}:00–{1:00}:59", dateKey, hourOptional)
                    : dateKey;
                _setFooterNotice("Filtered all Forensic Heatmaps to " + span + " — click Reset to widen timeframe.");
            }
        }

        private ContextMenu BuildCountryContextMenu(HeatmapCountryBucket cb)
        {
            ContextMenu cm = WidgetTheme.MakeBlueTeamContextMenu();
            PopulateCountryContextMenu(cm, cb);
            return cm;
        }

        private void PopulateCountryContextMenu(ContextMenu cm, HeatmapCountryBucket cb)
        {
            if (cm == null) return;
            cm.Items.Clear();
            if (cb == null) return;

            HeatmapActorRef topAct = (cb.TopActorRefs != null && cb.TopActorRefs.Count > 0) ? cb.TopActorRefs[0] : null;
            string topDom = FirstTokenFromSummary(cb.TopDestinationsSummary);
            ForensicContextTarget target = new ForensicContextTarget
            {
                HeaderTitle = cb.CountryName + " (" + cb.CountryCode + ")",
                HeaderSubtitle = string.Format("WORLD HEATMAP · {0:N0} Callouts · {1:N0} Blocked · {2}",
                    cb.CalloutCount, cb.BlockedCount, ForensicTransferStore.FormatByteSize(cb.TotalBytes)),
                Pid = topAct != null ? topAct.SamplePid : 0,
                ProcessOrServiceName = topAct != null ? FormatActorProcessDisplay(topAct) : FirstTokenFromSummary(cb.TopActorsSummary),
                ExecutablePath = topAct != null ? topAct.ExecutablePath : "",
                Domain = topDom,
                CountryCode = cb.CountryCode,
                FilterToken = !string.IsNullOrEmpty(topDom) ? topDom : cb.CountryName,
                ModalOwnerWindow = Window.GetWindow(this)
            };

            ForensicContextMenuBuilder.PopulateUniversalMenu(cm, this, target, delegate(ContextMenu m)
            {
                m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("WORLD MAP & ACTORS"));
                if (cb.TopActorRefs != null && cb.TopActorRefs.Count > 1)
                {
                    AddAnalyzeTrafficMenuItems(m, cb.TopActorRefs, cb.TopActorsSummary, cb.CountryName + " (" + cb.CountryCode + ")");
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                }
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "🔍 Zoom into " + cb.CountryName + " (States, Cities & IPs)",
                    WidgetTheme.BrushCyan,
                    true,
                    delegate { DrillIntoCountryOnMap(cb.CountryCode, cb); }));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "📋 Copy Country Traffic Summary",
                    WidgetTheme.BrushTextPrimary,
                    true,
                    delegate
                    {
                        try
                        {
                            Clipboard.SetText(BuildCountryTooltip(cb));
                            if (_setFooterNotice != null) _setFooterNotice("Copied country heatmap summary for " + cb.CountryName + ".");
                        }
                        catch { }
                    }));
            });
        }

        private ContextMenu BuildCityContextMenu(HeatmapCityEndpointBucket cb)
        {
            ContextMenu cm = WidgetTheme.MakeBlueTeamContextMenu();
            PopulateCityContextMenu(cm, cb);
            return cm;
        }

        private void PopulateCityContextMenu(ContextMenu cm, HeatmapCityEndpointBucket cb)
        {
            if (cm == null) return;
            cm.Items.Clear();
            if (cb == null) return;

            HeatmapActorRef topAct = (cb.TopActorRefs != null && cb.TopActorRefs.Count > 0) ? cb.TopActorRefs[0] : null;
            string sampleDom = FirstTokenFromSummary(cb.TopDomainsSummary);
            string sampleIp = FirstTokenFromSummary(cb.TopIpsSummary);

            ForensicContextTarget target = new ForensicContextTarget
            {
                HeaderTitle = cb.DisplayCityState + " (" + cb.CountryCode + ")",
                HeaderSubtitle = string.Format("CITY CALLOUTS · {0:N0} Calls · {1} IPs · {2} Domains",
                    cb.CalloutCount, cb.UniqueIpsCount, cb.UniqueDomainsCount),
                Pid = topAct != null ? topAct.SamplePid : 0,
                ProcessOrServiceName = topAct != null ? FormatActorProcessDisplay(topAct) : FirstTokenFromSummary(cb.TopActorsSummary),
                ExecutablePath = topAct != null ? topAct.ExecutablePath : "",
                Domain = sampleDom,
                RemoteIp = sampleIp,
                CountryCode = cb.CountryCode,
                FilterToken = !string.IsNullOrEmpty(sampleDom) ? sampleDom : (!string.IsNullOrEmpty(sampleIp) ? sampleIp : cb.City),
                ModalOwnerWindow = Window.GetWindow(this)
            };

            ForensicContextMenuBuilder.PopulateUniversalMenu(cm, this, target, delegate(ContextMenu m)
            {
                m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("CITY MAP & CLIPBOARD"));
                if (cb.TopActorRefs != null && cb.TopActorRefs.Count > 1)
                {
                    AddAnalyzeTrafficMenuItems(m, cb.TopActorRefs, cb.TopActorsSummary, cb.DisplayCityState + " (" + cb.CountryCode + ")");
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                }
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "🔍 Zoom Map to " + cb.DisplayCityState,
                    WidgetTheme.BrushCyan,
                    true,
                    delegate
                    {
                        _selectedCityBucket = cb;
                        _selectedCountryCode = cb.CountryCode;
                        UpdateSelectedCityCard(cb);
                        FocusWorldMapOnCoordinates(cb.Longitude, cb.Latitude, Math.Max(_worldZoom, 6.5));
                    }));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "📋 Copy City / IPs / Domains",
                    WidgetTheme.BrushTextPrimary,
                    true,
                    delegate
                    {
                        try
                        {
                            Clipboard.SetText(BuildCityTooltip(cb));
                            if (_setFooterNotice != null) _setFooterNotice("Copied city endpoint details for " + cb.DisplayCityState + ".");
                        }
                        catch { }
                    }));
            });
        }

        private ContextMenu BuildCalendarDayContextMenu(string dateKey, HeatmapDayBucket bucket)
        {
            ContextMenu cm = WidgetTheme.MakeBlueTeamContextMenu();
            if (bucket == null) return cm;

            HeatmapActorRef topAct = (bucket.TopActorRefs != null && bucket.TopActorRefs.Count > 0) ? bucket.TopActorRefs[0] : null;
            ForensicContextTarget target = new ForensicContextTarget
            {
                HeaderTitle = "Calendar Usage · " + dateKey,
                HeaderSubtitle = string.Format("{0:N0} Sessions · ↑ {1} · Total {2}",
                    bucket.SessionCount,
                    ForensicTransferStore.FormatByteSize(bucket.BytesSent),
                    ForensicTransferStore.FormatByteSize(bucket.TotalBytes)),
                Pid = topAct != null ? topAct.SamplePid : 0,
                ProcessOrServiceName = topAct != null ? FormatActorProcessDisplay(topAct) : FirstTokenFromSummary(bucket.TopActorSummary),
                ExecutablePath = topAct != null ? topAct.ExecutablePath : "",
                Domain = FirstTokenFromSummary(bucket.TopDestinationSummary),
                ModalOwnerWindow = Window.GetWindow(this)
            };

            ForensicContextMenuBuilder.PopulateUniversalMenu(cm, this, target, delegate(ContextMenu m)
            {
                m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("CALENDAR DRILL-DOWN"));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "📅 Inspect 24-Hour Breakdown for " + dateKey,
                    WidgetTheme.BrushCyan,
                    true,
                    delegate { SelectCalendarDay(dateKey); }));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "🔍 Filter All Heatmaps to " + dateKey,
                    WidgetTheme.BrushAmberBright,
                    true,
                    delegate { FilterHeatmapsToDayOrHour(dateKey, -1); }));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "📋 Copy Day Usage Summary",
                    WidgetTheme.BrushTextPrimary,
                    true,
                    delegate
                    {
                        try
                        {
                            Clipboard.SetText(BuildCalendarDayTooltip(dateKey, bucket));
                            if (_setFooterNotice != null) _setFooterNotice("Copied daily usage summary for " + dateKey + ".");
                        }
                        catch { }
                    }));
            });
            return cm;
        }

        private ContextMenu BuildCalendarHourContextMenu(string dateKey, HeatmapHourBucket hb)
        {
            ContextMenu cm = WidgetTheme.MakeBlueTeamContextMenu();
            if (hb == null) return cm;

            string hrLabel = string.Format("{0} {1:00}:00–{1:00}:59", dateKey, hb.Hour);
            HeatmapActorRef topAct = (hb.TopActorRefs != null && hb.TopActorRefs.Count > 0) ? hb.TopActorRefs[0] : null;
            ForensicContextTarget target = new ForensicContextTarget
            {
                HeaderTitle = "Hourly Window · " + hrLabel,
                HeaderSubtitle = string.Format("{0:N0} Flows · ↑ {1} · Total {2}",
                    hb.SessionCount,
                    ForensicTransferStore.FormatByteSize(hb.BytesSent),
                    ForensicTransferStore.FormatByteSize(hb.TotalBytes)),
                Pid = topAct != null ? topAct.SamplePid : 0,
                ProcessOrServiceName = topAct != null ? FormatActorProcessDisplay(topAct) : FirstTokenFromSummary(hb.TopActor),
                ExecutablePath = topAct != null ? topAct.ExecutablePath : "",
                Domain = FirstTokenFromSummary(hb.TopDestination),
                ModalOwnerWindow = Window.GetWindow(this)
            };

            ForensicContextMenuBuilder.PopulateUniversalMenu(cm, this, target, delegate(ContextMenu m)
            {
                m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("HOURLY FILTER & CLIPBOARD"));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "🔍 Filter All Heatmaps to " + hrLabel,
                    WidgetTheme.BrushAmberBright,
                    true,
                    delegate { FilterHeatmapsToDayOrHour(dateKey, hb.Hour); }));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "📋 Copy Hour Usage Summary",
                    WidgetTheme.BrushTextPrimary,
                    true,
                    delegate
                    {
                        try
                        {
                            string txt = string.Format("{0} | Out={1} In={2} Total={3} | Flows={4} Blk={5} | TopActor={6} | TopDest={7}",
                                hrLabel,
                                ForensicTransferStore.FormatByteSize(hb.BytesSent),
                                ForensicTransferStore.FormatByteSize(hb.BytesReceived),
                                ForensicTransferStore.FormatByteSize(hb.TotalBytes),
                                hb.SessionCount,
                                hb.BlockedCount,
                                hb.TopActor ?? "—",
                                hb.TopDestination ?? "—");
                            Clipboard.SetText(txt);
                            if (_setFooterNotice != null) _setFooterNotice("Copied hourly usage summary for " + hrLabel + ".");
                        }
                        catch { }
                    }));
            });
            return cm;
        }

        private ContextMenu BuildActorHeatmapContextMenu(HeatmapActorBucket actor)
        {
            ContextMenu cm = WidgetTheme.MakeBlueTeamContextMenu();
            PopulateActorHeatmapContextMenu(cm, actor);
            return cm;
        }

        private void PopulateActorHeatmapContextMenu(ContextMenu cm, HeatmapActorBucket actor)
        {
            if (cm == null) return;
            cm.Items.Clear();
            if (actor == null) return;

            string shortName = actor.DisplayName;
            if (shortName.Length > 34) shortName = shortName.Substring(0, 33) + "…";
            string topDest = FirstTokenFromSummary(actor.TopDestinationsSummary);

            ForensicContextTarget target = new ForensicContextTarget
            {
                HeaderTitle = actor.DisplayName,
                HeaderSubtitle = string.Format("{0} · {1:N0} Sessions · Total {2}",
                    actor.IsService ? "WINDOWS SERVICE" : "PROCESS",
                    actor.SessionCount,
                    ForensicTransferStore.FormatByteSize(actor.TotalBytes)),
                Pid = actor.SamplePid,
                ProcessOrServiceName = FormatActorProcessDisplay(actor),
                ExecutablePath = actor.ExecutablePath,
                Domain = topDest,
                FilterToken = ResolveActorFilterToken(actor),
                ModalOwnerWindow = Window.GetWindow(this)
            };

            ForensicContextMenuBuilder.PopulateUniversalMenu(cm, this, target, delegate(ContextMenu m)
            {
                m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("DIRECT HEATMAP PIVOTS"));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "🌍 Send to World Map (Filtered to " + shortName + ")",
                    WidgetTheme.BrushCyan,
                    true,
                    delegate { SendActorToHeatmapMode(actor, 0); }));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "📅 Send to Calendar & Hourly Usage (Filtered to " + shortName + ")",
                    WidgetTheme.BrushCyan,
                    true,
                    delegate { SendActorToHeatmapMode(actor, 1); }));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "🛡 Send to Blue-Team Exposure Matrix (Filtered to " + shortName + ")",
                    WidgetTheme.BrushAmberBright,
                    true,
                    delegate { SendActorToHeatmapMode(actor, 3); }));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "📋 Copy Service / Process Summary",
                    WidgetTheme.BrushTextPrimary,
                    true,
                    delegate
                    {
                        try
                        {
                            string txt = string.Format("[{0}] {1} | Total={2} (Out={3} In={4}) | Sessions={5} Blk={6} | Countries={7} | Endpoints={8}",
                                actor.IsService ? "SERVICE" : "PROCESS",
                                actor.DisplayName,
                                ForensicTransferStore.FormatByteSize(actor.TotalBytes),
                                ForensicTransferStore.FormatByteSize(actor.BytesSent),
                                ForensicTransferStore.FormatByteSize(actor.BytesReceived),
                                actor.SessionCount,
                                actor.BlockedCount,
                                actor.UniqueCountriesCount,
                                actor.TopDestinationsSummary ?? "—");
                            Clipboard.SetText(txt);
                            if (_setFooterNotice != null) _setFooterNotice("Copied summary for " + actor.DisplayName + ".");
                        }
                        catch { }
                    }));
            });
        }

        private ContextMenu BuildBlueTeamMatrixContextMenu(HeatmapBlueTeamRow row, HeatmapMatrixCell cellOptional)
        {
            ContextMenu cm = WidgetTheme.MakeBlueTeamContextMenu();
            if (row == null) return cm;

            string shortName = row.ActorDisplay;
            if (shortName.Length > 34) shortName = shortName.Substring(0, 33) + "…";
            string token = ResolveActorFilterToken(row);
            string cellEndpoint = cellOptional != null ? FirstTokenFromSummary(cellOptional.EvidenceSummary) : "";

            ForensicContextTarget target = new ForensicContextTarget
            {
                HeaderTitle = cellOptional != null ? (row.ActorDisplay + " · " + cellOptional.ColumnTitle) : row.ActorDisplay,
                HeaderSubtitle = string.Format("BLUE-TEAM EXPOSURE MATRIX · {0}", row.IsService ? "SERVICE" : "PROCESS"),
                Pid = row.SamplePid,
                ProcessOrServiceName = FormatActorProcessDisplay(row),
                ExecutablePath = row.ExecutablePath,
                Domain = cellEndpoint,
                FilterToken = token,
                ModalOwnerWindow = Window.GetWindow(this)
            };

            ForensicContextMenuBuilder.PopulateUniversalMenu(cm, this, target, delegate(ContextMenu m)
            {
                m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("MATRIX PIVOTS & EVIDENCE"));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "🌍 Send " + shortName + " to World Map",
                    WidgetTheme.BrushCyan,
                    true,
                    delegate { SendActorTokenToHeatmapMode(token, row.ActorDisplay, 0); }));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "📅 Send " + shortName + " to Calendar & Hourly Usage",
                    WidgetTheme.BrushCyan,
                    true,
                    delegate { SendActorTokenToHeatmapMode(token, row.ActorDisplay, 1); }));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "📋 Copy Forensic Evidence",
                    WidgetTheme.BrushTextPrimary,
                    true,
                    delegate
                    {
                        try
                        {
                            string txt = cellOptional != null
                                ? string.Format("[{0}] {1} x {2} | Events={3} Blk={4} | Total={5} (Out={6} In={7}, {8:0.0}% Out) | Endpoints={9}",
                                    row.IsService ? "SERVICE" : "PROCESS",
                                    row.ActorDisplay,
                                    cellOptional.ColumnTitle,
                                    cellOptional.EventCount,
                                    cellOptional.BlockedCount,
                                    ForensicTransferStore.FormatByteSize(cellOptional.TotalBytes),
                                    ForensicTransferStore.FormatByteSize(cellOptional.BytesSent),
                                    ForensicTransferStore.FormatByteSize(cellOptional.BytesReceived),
                                    cellOptional.UploadRatioPct,
                                    cellOptional.EvidenceSummary ?? "—")
                                : string.Format("[{0}] {1} | Out={2} | Total={3} | RiskScore={4:0.0}",
                                    row.IsService ? "SERVICE" : "PROCESS",
                                    row.ActorDisplay,
                                ForensicTransferStore.FormatByteSize(row.BytesSent),
                                ForensicTransferStore.FormatByteSize(row.TotalBytes),
                                row.RiskWeight);
                        Clipboard.SetText(txt);
                        if (_setFooterNotice != null) _setFooterNotice("Copied Blue-Team exposure evidence for " + row.ActorDisplay + ".");
                    }
                        catch { }
                    }));
            });
            return cm;
        }

        private static double ProjectLon(double lon, double padX, double mapW)
        {
            double clamped = Math.Max(-180.0, Math.Min(180.0, lon));
            return padX + ((clamped + 180.0) / 360.0) * mapW;
        }

        private static double ProjectLat(double lat, double padY, double mapH)
        {
            const double maxLat = 82.0;
            const double minLat = -58.0;
            double clamped = Math.Max(minLat, Math.Min(maxLat, lat));
            return padY + ((maxLat - clamped) / (maxLat - minLat)) * mapH;
        }

        // ====================================================================
        // MODE 1: CALENDAR DAILY USAGE + CLICKABLE 24-HOUR BREAKDOWN HEATMAP
        // ====================================================================
        private Grid BuildCalendarStage()
        {
            Grid g = new Grid { Visibility = Visibility.Collapsed };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.18, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.0, GridUnitType.Star) });

            // Left: Monthly Calendar Heatmap
            Border calCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 8, 10, 8),
                Margin = new Thickness(0, 0, 8, 0)
            };

            Grid calGrid = new Grid();
            calGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Month Nav
            calGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Day-of-week header
            calGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // 6x7 days

            Grid navRow = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            navRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            navRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            navRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            Button prevBtn = WidgetTheme.MakeTacticalButton("◀ Prev", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2.5, 8, 2.5));
            prevBtn.MinHeight = 23;
            prevBtn.Click += delegate
            {
                _displayedMonthFirstDay = _displayedMonthFirstDay.AddMonths(-1);
                RenderCalendarAndHourly();
            };
            SetColumn(prevBtn, 0);
            navRow.Children.Add(prevBtn);

            _calendarMonthTitle = WidgetTheme.MakeSingleLineText(
                _displayedMonthFirstDay.ToString("MMMM yyyy", CultureInfo.InvariantCulture).ToUpperInvariant(),
                12.4, FontWeights.Bold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontMono);
            _calendarMonthTitle.HorizontalAlignment = HorizontalAlignment.Center;
            _calendarMonthTitle.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(_calendarMonthTitle, 1);
            navRow.Children.Add(_calendarMonthTitle);

            StackPanel nextGroup = new StackPanel { Orientation = Orientation.Horizontal };
            Button nextBtn = WidgetTheme.MakeTacticalButton("Next ▶", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2.5, 8, 2.5));
            nextBtn.MinHeight = 23;
            nextBtn.Margin = new Thickness(0, 0, 4, 0);
            nextBtn.Click += delegate
            {
                _displayedMonthFirstDay = _displayedMonthFirstDay.AddMonths(1);
                RenderCalendarAndHourly();
            };
            nextGroup.Children.Add(nextBtn);

            Button todayBtn = WidgetTheme.MakeTacticalButton("Today", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(8, 2.5, 8, 2.5));
            todayBtn.MinHeight = 23;
            todayBtn.Click += delegate
            {
                DateTime nowZone = UserDisplaySettings.Current.ConvertUtcToDisplayZone(DateTime.UtcNow);
                _displayedMonthFirstDay = new DateTime(nowZone.Year, nowZone.Month, 1);
                _selectedCalendarDateKey = nowZone.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                RenderCalendarAndHourly();
            };
            nextGroup.Children.Add(todayBtn);
            SetColumn(nextGroup, 2);
            navRow.Children.Add(nextGroup);

            SetRow(navRow, 0);
            calGrid.Children.Add(navRow);

            UniformGrid dowHeader = new UniformGrid { Columns = 7, Margin = new Thickness(0, 0, 0, 4) };
            string[] dows = new string[] { "SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT" };
            for (int i = 0; i < 7; i++)
            {
                TextBlock dt = WidgetTheme.MakeSingleLineText(dows[i], 9.6, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
                dt.HorizontalAlignment = HorizontalAlignment.Center;
                dowHeader.Children.Add(dt);
            }
            SetRow(dowHeader, 1);
            calGrid.Children.Add(dowHeader);

            _calendarDaysGrid = new UniformGrid { Rows = 6, Columns = 7 };
            SetRow(_calendarDaysGrid, 2);
            calGrid.Children.Add(_calendarDaysGrid);

            calCard.Child = calGrid;
            SetColumn(calCard, 0);
            g.Children.Add(calCard);

            // Right: Clicked Day 24-Hour Breakdown Heatmap
            Border hrCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 8, 10, 8)
            };

            Grid hrGrid = new Grid();
            hrGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Day header
            hrGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // 4x6 24-hour tiles
            hrGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Selected hour detail footer

            StackPanel hrHdr = new StackPanel { Margin = new Thickness(0, 0, 0, 6) };
            _hourlyHeaderTitle = WidgetTheme.MakeSingleLineText("24-HOUR BREAKDOWN", 12.0, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            hrHdr.Children.Add(_hourlyHeaderTitle);
            _hourlyHeaderSub = WidgetTheme.MakeSingleLineText("Click any calendar day on the left to inspect its 24 hourly usage blocks (00:00–23:00)", 10.4, FontWeights.Normal, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            _hourlyHeaderSub.Margin = new Thickness(0, 2, 0, 0);
            hrHdr.Children.Add(_hourlyHeaderSub);
            SetRow(hrHdr, 0);
            hrGrid.Children.Add(hrHdr);

            _hourlyCellsGrid = new UniformGrid { Rows = 4, Columns = 6 };
            SetRow(_hourlyCellsGrid, 1);
            hrGrid.Children.Add(_hourlyCellsGrid);

            Border hrFoot = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(9, 6, 9, 6),
                Margin = new Thickness(0, 6, 0, 0)
            };
            _selectedHourDetailText = new TextBlock
            {
                Text = "Click any hour block above to view top service/process, destination, and upload/download split.",
                FontFamily = WidgetTheme.FontMono,
                FontSize = 10.4,
                Foreground = WidgetTheme.BrushTextPrimary,
                TextWrapping = TextWrapping.Wrap
            };
            hrFoot.Child = _selectedHourDetailText;
            SetRow(hrFoot, 2);
            hrGrid.Children.Add(hrFoot);

            hrCard.Child = hrGrid;
            SetColumn(hrCard, 1);
            g.Children.Add(hrCard);
            return g;
        }

        public void SelectCalendarDay(string dateKey)
        {
            if (string.IsNullOrEmpty(dateKey)) return;
            _selectedCalendarDateKey = dateKey;
            DateTime dt;
            if (DateTime.TryParseExact(dateKey, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out dt))
            {
                _displayedMonthFirstDay = new DateTime(dt.Year, dt.Month, 1);
            }
            _selectedHourIndex = -1;
            RenderCalendarAndHourly();
        }

        private void RenderCalendarAndHourly()
        {
            if (_calendarDaysGrid == null || _hourlyCellsGrid == null) return;

            Dictionary<string, HeatmapDayBucket> dayMap = new Dictionary<string, HeatmapDayBucket>(StringComparer.OrdinalIgnoreCase);
            double maxDayVal = 0.0;
            HeatmapDayBucket latestActiveDay = null;

            if (_latestReport != null && _latestReport.CalendarDays != null)
            {
                for (int i = 0; i < _latestReport.CalendarDays.Count; i++)
                {
                    HeatmapDayBucket db = _latestReport.CalendarDays[i];
                    if (db == null || string.IsNullOrEmpty(db.DateKey)) continue;
                    dayMap[db.DateKey] = db;
                    double v = _calendarUseTotalMetric ? (double)db.TotalBytes : (double)db.BytesSent;
                    if (v <= 0 && db.SessionCount > 0) v = db.SessionCount * 32.0;
                    if (v > maxDayVal) maxDayVal = v;
                    if (latestActiveDay == null || string.CompareOrdinal(db.DateKey, latestActiveDay.DateKey) > 0)
                    {
                        latestActiveDay = db;
                    }
                }
            }

            if (string.IsNullOrEmpty(_selectedCalendarDateKey) && latestActiveDay != null)
            {
                _selectedCalendarDateKey = latestActiveDay.DateKey;
                DateTime parsedLatest;
                if (DateTime.TryParseExact(latestActiveDay.DateKey, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out parsedLatest))
                {
                    _displayedMonthFirstDay = new DateTime(parsedLatest.Year, parsedLatest.Month, 1);
                }
            }

            if (_calendarMonthTitle != null)
            {
                _calendarMonthTitle.Text = string.Format("{0}  [{1}]",
                    _displayedMonthFirstDay.ToString("MMMM yyyy", CultureInfo.InvariantCulture).ToUpperInvariant(),
                    UserDisplaySettings.Current.TimezoneShortBadge);
            }

            _calendarDaysGrid.Children.Clear();
            DateTime firstOfMonth = new DateTime(_displayedMonthFirstDay.Year, _displayedMonthFirstDay.Month, 1);
            int leadOffset = (int)firstOfMonth.DayOfWeek;
            DateTime gridStart = firstOfMonth.AddDays(-leadOffset);
            string todayKey = UserDisplaySettings.Current.ConvertUtcToDisplayZone(DateTime.UtcNow).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

            for (int cellIdx = 0; cellIdx < 42; cellIdx++)
            {
                DateTime cellDate = gridStart.AddDays(cellIdx);
                bool inMonth = (cellDate.Month == firstOfMonth.Month && cellDate.Year == firstOfMonth.Year);
                string dKey = cellDate.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

                HeatmapDayBucket bucket;
                dayMap.TryGetValue(dKey, out bucket);

                long metricBytes = bucket != null ? (_calendarUseTotalMetric ? bucket.TotalBytes : bucket.BytesSent) : 0L;
                int flows = bucket != null ? bucket.SessionCount : 0;
                int blocked = bucket != null ? bucket.BlockedCount : 0;

                double effVal = metricBytes > 0 ? (double)metricBytes : (flows > 0 ? flows * 32.0 : 0.0);
                double t01 = ComputeLogNormalizedIntensity(effVal, maxDayVal);

                SolidColorBrush fill;
                SolidColorBrush stroke;
                SolidColorBrush fg;
                EvaluateThermalBrushes(t01, blocked > 0 && metricBytes == 0, out fill, out stroke, out fg);

                bool isSelected = string.Equals(dKey, _selectedCalendarDateKey, StringComparison.OrdinalIgnoreCase);
                bool isToday = string.Equals(dKey, todayKey, StringComparison.OrdinalIgnoreCase);

                Border tile = new Border
                {
                    Background = fill,
                    BorderBrush = isSelected ? WidgetTheme.BrushCyan : stroke,
                    BorderThickness = new Thickness(isSelected ? 2.0 : 1.0),
                    CornerRadius = new CornerRadius(4),
                    Margin = new Thickness(2),
                    Padding = new Thickness(5, 3, 5, 3),
                    Opacity = inMonth ? 1.0 : 0.42,
                    Cursor = Cursors.Hand,
                    ToolTip = BuildCalendarDayTooltip(dKey, bucket)
                };

                Grid tg = new Grid();
                tg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                tg.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
                tg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

                DockPanel topLine = new DockPanel();
                TextBlock dayNum = WidgetTheme.MakeSingleLineText(
                    cellDate.Day.ToString(CultureInfo.InvariantCulture),
                    10.6,
                    isSelected || isToday ? FontWeights.Bold : FontWeights.SemiBold,
                    isSelected ? WidgetTheme.BrushCyan : WidgetTheme.BrushTextPrimary,
                    WidgetTheme.FontMono);
                topLine.Children.Add(dayNum);

                if (isToday)
                {
                    TextBlock td = WidgetTheme.MakeSingleLineText("TODAY", 8.0, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
                    td.HorizontalAlignment = HorizontalAlignment.Right;
                    DockPanel.SetDock(td, Dock.Right);
                    topLine.Children.Add(td);
                }
                SetRow(topLine, 0);
                tg.Children.Add(topLine);

                TextBlock byteText = WidgetTheme.MakeSingleLineText(
                    ForensicTransferStore.FormatByteSize(metricBytes),
                    10.4,
                    metricBytes > 0 ? FontWeights.Bold : FontWeights.Normal,
                    metricBytes > 0 ? fg : WidgetTheme.BrushTextMuted,
                    WidgetTheme.FontMono);
                byteText.HorizontalAlignment = HorizontalAlignment.Right;
                byteText.VerticalAlignment = VerticalAlignment.Center;
                SetRow(byteText, 1);
                tg.Children.Add(byteText);

                TextBlock subFlows = WidgetTheme.MakeSingleLineText(
                    flows > 0 ? (flows.ToString("N0", CultureInfo.InvariantCulture) + " flows") : "0 flows",
                    8.6,
                    FontWeights.Normal,
                    flows > 0 ? WidgetTheme.BrushTextSecondary : WidgetTheme.BrushTextMuted,
                    WidgetTheme.FontMono);
                subFlows.HorizontalAlignment = HorizontalAlignment.Right;
                SetRow(subFlows, 2);
                tg.Children.Add(subFlows);

                tile.Child = tg;

                string capturedKey = dKey;
                DateTime capturedDate = cellDate;
                if (bucket != null && (bucket.TotalBytes > 0 || bucket.SessionCount > 0))
                {
                    tile.ContextMenu = BuildCalendarDayContextMenu(capturedKey, bucket);
                }
                tile.MouseLeftButtonDown += delegate
                {
                    _selectedCalendarDateKey = capturedKey;
                    _displayedMonthFirstDay = new DateTime(capturedDate.Year, capturedDate.Month, 1);
                    _selectedHourIndex = -1;
                    RenderCalendarAndHourly();
                };

                _calendarDaysGrid.Children.Add(tile);
            }

            HeatmapDayBucket selDay;
            dayMap.TryGetValue(_selectedCalendarDateKey, out selDay);
            RenderHourlyBreakdownForDay(_selectedCalendarDateKey, selDay);
        }

        private void RenderHourlyBreakdownForDay(string dateKey, HeatmapDayBucket day)
        {
            _hourlyCellsGrid.Children.Clear();
            string labelDate = !string.IsNullOrEmpty(dateKey) ? dateKey : "Selected Day";

            if (day == null)
            {
                _hourlyHeaderTitle.Text = "24-HOUR BREAKDOWN  ·  " + labelDate;
                _hourlyHeaderSub.Text = "Measured Daily Usage: ↑ 0 B  ·  ↓ 0 B  ·  Total: 0 B  ·  0 Sessions";
            }
            else
            {
                _hourlyHeaderTitle.Text = "24-HOUR BREAKDOWN  ·  " + day.DateKey;
                _hourlyHeaderSub.Text = string.Format("↑ Outbound: {0}  ·  ↓ Inbound: {1}  ·  Total: {2}  ·  Sessions: {3:N0} (Blk: {4})",
                    ForensicTransferStore.FormatByteSize(day.BytesSent),
                    ForensicTransferStore.FormatByteSize(day.BytesReceived),
                    ForensicTransferStore.FormatByteSize(day.TotalBytes),
                    day.SessionCount,
                    day.BlockedCount);
            }

            double maxHrVal = 0.0;
            HeatmapHourBucket peakHour = null;
            if (day != null && day.Hours != null)
            {
                for (int h = 0; h < day.Hours.Count; h++)
                {
                    HeatmapHourBucket hb = day.Hours[h];
                    if (hb == null) continue;
                    double v = _calendarUseTotalMetric ? (double)hb.TotalBytes : (double)hb.BytesSent;
                    if (v <= 0 && hb.SessionCount > 0) v = hb.SessionCount * 32.0;
                    if (v > maxHrVal)
                    {
                        maxHrVal = v;
                        peakHour = hb;
                    }
                }
            }

            if (_selectedHourIndex < 0 && peakHour != null)
            {
                _selectedHourIndex = peakHour.Hour;
            }

            HeatmapHourBucket activeDetailHour = null;

            for (int h = 0; h < 24; h++)
            {
                HeatmapHourBucket hb = (day != null && day.Hours != null && h < day.Hours.Count) ? day.Hours[h] : null;
                long metricBytes = hb != null ? (_calendarUseTotalMetric ? hb.TotalBytes : hb.BytesSent) : 0L;
                int flows = hb != null ? hb.SessionCount : 0;
                int blk = hb != null ? hb.BlockedCount : 0;

                double eff = metricBytes > 0 ? (double)metricBytes : (flows > 0 ? flows * 32.0 : 0.0);
                double t01 = ComputeLogNormalizedIntensity(eff, maxHrVal);

                SolidColorBrush fill;
                SolidColorBrush stroke;
                SolidColorBrush fg;
                EvaluateThermalBrushes(t01, blk > 0 && metricBytes == 0, out fill, out stroke, out fg);

                bool isSelHr = (h == _selectedHourIndex);
                if (isSelHr) activeDetailHour = hb;

                Border cell = new Border
                {
                    Background = fill,
                    BorderBrush = isSelHr ? WidgetTheme.BrushCyan : stroke,
                    BorderThickness = new Thickness(isSelHr ? 1.9 : 1.0),
                    CornerRadius = new CornerRadius(4),
                    Margin = new Thickness(2),
                    Padding = new Thickness(5, 3, 5, 3),
                    Cursor = Cursors.Hand
                };

                StackPanel sp = new StackPanel();
                sp.Children.Add(WidgetTheme.MakeSingleLineText(
                    string.Format("{0:00}:00", h),
                    9.8,
                    FontWeights.Bold,
                    isSelHr ? WidgetTheme.BrushCyan : WidgetTheme.BrushTextSecondary,
                    WidgetTheme.FontMono));

                TextBlock valTb = WidgetTheme.MakeSingleLineText(
                    ForensicTransferStore.FormatByteSize(metricBytes),
                    10.6,
                    metricBytes > 0 ? FontWeights.Bold : FontWeights.Normal,
                    metricBytes > 0 ? fg : WidgetTheme.BrushTextMuted,
                    WidgetTheme.FontMono);
                valTb.Margin = new Thickness(0, 2, 0, 1);
                sp.Children.Add(valTb);

                sp.Children.Add(WidgetTheme.MakeSingleLineText(
                    flows > 0 ? (flows + " fl") : "0 fl",
                    8.6,
                    FontWeights.Normal,
                    flows > 0 ? WidgetTheme.BrushTextSecondary : WidgetTheme.BrushTextMuted,
                    WidgetTheme.FontMono));

                cell.Child = sp;

                int capturedHr = h;
                if (hb != null && (hb.TotalBytes > 0 || hb.SessionCount > 0))
                {
                    cell.ContextMenu = BuildCalendarHourContextMenu(labelDate, hb);
                    cell.ToolTip = string.Format("{0} {1:00}:00–{1:00}:59  ·  Total: {2} (↑ {3} / ↓ {4})\nTop Actor: {5}  ·  Top Dest: {6}\nRight-click to analyze initiating process flow in Network Traffic Analysis",
                        labelDate,
                        hb.Hour,
                        ForensicTransferStore.FormatByteSize(hb.TotalBytes),
                        ForensicTransferStore.FormatByteSize(hb.BytesSent),
                        ForensicTransferStore.FormatByteSize(hb.BytesReceived),
                        !string.IsNullOrEmpty(hb.TopActor) ? hb.TopActor : "—",
                        !string.IsNullOrEmpty(hb.TopDestination) ? hb.TopDestination : "—");
                }
                cell.MouseLeftButtonDown += delegate
                {
                    _selectedHourIndex = capturedHr;
                    RenderHourlyBreakdownForDay(dateKey, day);
                };

                _hourlyCellsGrid.Children.Add(cell);
            }

            if (_selectedHourDetailText != null)
            {
                if (activeDetailHour != null && (activeDetailHour.TotalBytes > 0 || activeDetailHour.SessionCount > 0))
                {
                    _selectedHourDetailText.Text = string.Format(
                        "{0} {1:00}:00–{1:00}:59  ·  ↑ Out: {2}  ·  ↓ In: {3}  ·  Total: {4}  ·  Flows: {5} (Blk: {6})\nTop Actor: {7}   ·   Top Destination: {8}",
                        labelDate,
                        activeDetailHour.Hour,
                        ForensicTransferStore.FormatByteSize(activeDetailHour.BytesSent),
                        ForensicTransferStore.FormatByteSize(activeDetailHour.BytesReceived),
                        ForensicTransferStore.FormatByteSize(activeDetailHour.TotalBytes),
                        activeDetailHour.SessionCount,
                        activeDetailHour.BlockedCount,
                        !string.IsNullOrEmpty(activeDetailHour.TopActor) ? activeDetailHour.TopActor : "—",
                        !string.IsNullOrEmpty(activeDetailHour.TopDestination) ? activeDetailHour.TopDestination : "—");
                }
                else if (_selectedHourIndex >= 0)
                {
                    _selectedHourDetailText.Text = string.Format(
                        "{0} {1:00}:00–{1:00}:59  ·  Measured Usage: 0 B (0 sessions recorded in this hour).",
                        labelDate,
                        _selectedHourIndex);
                }
                else
                {
                    _selectedHourDetailText.Text = string.Format(
                        "{0}  ·  Measured Daily Usage: 0 B across all 24 hours (00:00–23:00).",
                        labelDate);
                }
            }
        }

        private static string BuildCalendarDayTooltip(string dateKey, HeatmapDayBucket b)
        {
            if (b == null || (b.TotalBytes == 0 && b.SessionCount == 0))
            {
                return dateKey + " — 0 B transferred (0 sessions) · Click to view 24-hour grid";
            }
            StringBuilder sb = new StringBuilder();
            sb.AppendFormat("{0} — ↑ Outbound: {1}  ·  ↓ Inbound: {2}  ·  Total: {3}",
                dateKey,
                ForensicTransferStore.FormatByteSize(b.BytesSent),
                ForensicTransferStore.FormatByteSize(b.BytesReceived),
                ForensicTransferStore.FormatByteSize(b.TotalBytes));
            sb.AppendLine();
            sb.AppendFormat("Sessions: {0:N0}  ·  Blocked: {1:N0}", b.SessionCount, b.BlockedCount);
            if (!string.IsNullOrEmpty(b.TopActorSummary))
            {
                sb.AppendLine().Append("Top Actors: ").Append(b.TopActorSummary);
            }
            if (!string.IsNullOrEmpty(b.TopDestinationSummary))
            {
                sb.AppendLine().Append("Top Destinations: ").Append(b.TopDestinationSummary);
            }
            sb.AppendLine().Append("Click to drill into 24-hour breakdown ->");
            return sb.ToString();
        }

        // ====================================================================
        // MODE 2: SERVICES & PROCESSES USAGE HEATMAP
        // ====================================================================
        private Grid BuildActorsStage()
        {
            Grid g = new Grid { Visibility = Visibility.Collapsed };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.85, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.0, GridUnitType.Star), MinWidth = 300 });

            Border treemapFrame = new Border
            {
                Background = WidgetTheme.FreezeBrush(Color.FromRgb(9, 15, 25)),
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Margin = new Thickness(0, 0, 8, 0),
                ClipToBounds = true
            };
            _actorsTreemapCanvas = new Canvas { Background = Brushes.Transparent, ClipToBounds = true };
            _actorsTreemapCanvas.SizeChanged += delegate { RenderActorsTreemapCanvasOnly(); };
            treemapFrame.Child = _actorsTreemapCanvas;
            SetColumn(treemapFrame, 0);
            g.Children.Add(treemapFrame);

            Grid rightCol = new Grid();
            rightCol.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            rightCol.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Border actorCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(10, 7, 10, 7),
                Margin = new Thickness(0, 0, 0, 6)
            };
            StackPanel acSp = new StackPanel();
            _actorSelectedTitle = WidgetTheme.MakeSingleLineText("Select a Service or Process tile", 11.6, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            acSp.Children.Add(_actorSelectedTitle);
            _actorSelectedDetails = new TextBlock
            {
                Text = "Use [✓] Services and [✓] Processes checkboxes above to filter by service or process.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.5,
                Foreground = WidgetTheme.BrushTextPrimary,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 3, 0, 6)
            };
            acSp.Children.Add(_actorSelectedDetails);

            StackPanel actorActionRow = new StackPanel { Orientation = Orientation.Horizontal };
            Button pivotBtn = WidgetTheme.MakeTacticalButton("❖ Inspect in Network Traffic Analysis", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(9, 3, 9, 3));
            pivotBtn.HorizontalAlignment = HorizontalAlignment.Left;
            pivotBtn.Margin = new Thickness(0, 0, 6, 0);
            pivotBtn.Click += delegate
            {
                if (_selectedActorBucket != null && _pivotToProcessGraph != null)
                {
                    _pivotToProcessGraph(_selectedActorBucket.SamplePid, FormatActorProcessDisplay(_selectedActorBucket), _selectedActorBucket.ExecutablePath ?? "");
                }
            };
            actorActionRow.Children.Add(pivotBtn);

            Button editActorsColsBtn = WidgetTheme.MakeEditColumnsButton(
                delegate { return _actorsGrid; },
                _setFooterNotice,
                new Thickness(7, 2.5, 7, 2.5));
            editActorsColsBtn.MinHeight = 23;
            editActorsColsBtn.FontSize = 10.4;
            actorActionRow.Children.Add(editActorsColsBtn);
            acSp.Children.Add(actorActionRow);

            actorCard.Child = acSp;
            SetRow(actorCard, 0);
            rightCol.Children.Add(actorCard);

            _actorsGrid = new DataGrid();
            WidgetTheme.StyleDarkDataGrid(_actorsGrid);
            WidgetTheme.SetGridCopyNoticeHandler(_actorsGrid, _setFooterNotice);
            _actorsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Role", "TypeBadge", true, 54, 72));
            _actorsGrid.Columns.Add(WidgetTheme.MakeStarCol("Service / Process", "DisplayName", false, 120));
            _actorsGrid.Columns.Add(WidgetTheme.MakeRightAutoCol("Outbound ↑", "SentDisplay", "BytesSent", 78, 112));
            _actorsGrid.Columns.Add(WidgetTheme.MakeRightAutoCol("Total", "TotalDisplay", "TotalBytes", 78, 112));
            _actorsGrid.Columns.Add(WidgetTheme.MakeRightAutoCol("Flows", "FlowsDisplay", "SessionCount", 50, 74));
            WidgetTheme.RegisterTableColumnManager(_actorsGrid, "heatmaps.actors");
            _actorsGrid.SelectionChanged += delegate
            {
                ActorRowVm vm = _actorsGrid.SelectedItem as ActorRowVm;
                if (vm != null && vm.Source != null)
                {
                    _selectedActorBucket = vm.Source;
                    UpdateSelectedActorCard(vm.Source);
                    RenderActorsTreemapCanvasOnly();
                }
            };
            _actorsGrid.MouseDoubleClick += delegate
            {
                if (_selectedActorBucket != null && _pivotToProcessGraph != null)
                {
                    _pivotToProcessGraph(_selectedActorBucket.SamplePid, FormatActorProcessDisplay(_selectedActorBucket), _selectedActorBucket.ExecutablePath ?? "");
                }
            };
            _actorsGrid.PreviewMouseRightButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                SelectDataGridRowUnderMouse(_actorsGrid, e);
            };
            _actorsGrid.ContextMenu = WidgetTheme.MakeBlueTeamContextMenu();
            _actorsGrid.ContextMenuOpening += delegate(object s, ContextMenuEventArgs e)
            {
                ActorRowVm vm = _actorsGrid.SelectedItem as ActorRowVm;
                if (vm == null || vm.Source == null) { e.Handled = true; return; }
                PopulateActorHeatmapContextMenu(_actorsGrid.ContextMenu, vm.Source);
            };
            SetRow(_actorsGrid, 1);
            rightCol.Children.Add(_actorsGrid);

            SetColumn(rightCol, 1);
            g.Children.Add(rightCol);
            return g;
        }

        private List<HeatmapActorBucket> GetFilteredActors()
        {
            bool incSvc = _chkShowServices == null || _chkShowServices.IsChecked == true;
            bool incProc = _chkShowProcesses == null || _chkShowProcesses.IsChecked == true;

            List<HeatmapActorBucket> filtered = new List<HeatmapActorBucket>();
            if (_latestReport == null || _latestReport.Actors == null || (!incSvc && !incProc))
            {
                return filtered;
            }

            for (int i = 0; i < _latestReport.Actors.Count; i++)
            {
                HeatmapActorBucket a = _latestReport.Actors[i];
                if (a == null) continue;
                if (a.IsService && !incSvc) continue;
                if (!a.IsService && !incProc) continue;
                filtered.Add(a);
            }

            filtered.Sort(delegate(HeatmapActorBucket x, HeatmapActorBucket y)
            {
                long vx = _actorUseOutboundOnly ? x.BytesSent : x.TotalBytes;
                long vy = _actorUseOutboundOnly ? y.BytesSent : y.TotalBytes;
                int c = vy.CompareTo(vx);
                if (c != 0) return c;
                return y.SessionCount.CompareTo(x.SessionCount);
            });
            return filtered;
        }

        private void RenderActorsHeatmap()
        {
            List<HeatmapActorBucket> filtered = GetFilteredActors();
            List<ActorRowVm> rows = new List<ActorRowVm>(filtered.Count);

            bool foundSel = false;
            for (int i = 0; i < filtered.Count; i++)
            {
                HeatmapActorBucket a = filtered[i];
                if (_selectedActorBucket != null && string.Equals(_selectedActorBucket.ActorKey, a.ActorKey, StringComparison.OrdinalIgnoreCase))
                {
                    _selectedActorBucket = a;
                    foundSel = true;
                }
                rows.Add(new ActorRowVm
                {
                    Source = a,
                    TypeBadge = a.IsService ? "SVC" : "PROC",
                    DisplayName = a.DisplayName,
                    TotalBytes = a.TotalBytes,
                    BytesSent = a.BytesSent,
                    SessionCount = a.SessionCount,
                    SentDisplay = ForensicTransferStore.FormatByteSize(a.BytesSent),
                    TotalDisplay = ForensicTransferStore.FormatByteSize(a.TotalBytes),
                    FlowsDisplay = a.SessionCount.ToString("N0", CultureInfo.InvariantCulture)
                });
            }

            if (!foundSel)
            {
                _selectedActorBucket = filtered.Count > 0 ? filtered[0] : null;
            }

            if (_actorsGrid != null)
            {
                _actorsGrid.ItemsSource = rows;
            }
            UpdateSelectedActorCard(_selectedActorBucket);
            RenderActorsTreemapCanvasOnly();
        }

        private void UpdateSelectedActorCard(HeatmapActorBucket a)
        {
            if (_actorSelectedTitle == null) return;
            if (a == null)
            {
                bool incSvc = _chkShowServices == null || _chkShowServices.IsChecked == true;
                bool incProc = _chkShowProcesses == null || _chkShowProcesses.IsChecked == true;
                _actorSelectedTitle.Text = (!incSvc && !incProc) ? "No Role Selected" : "No Matching Services or Processes";
                _actorSelectedDetails.Text = (!incSvc && !incProc)
                    ? "Check [✓] Services and/or [✓] Processes in the toolbar above to display usage tiles."
                    : "0 measured bytes / sessions matched the active role filter in this timeframe.";
                return;
            }

            _actorSelectedTitle.Text = string.Format("[{0}] {1}", a.IsService ? "SERVICE" : "PROCESS", a.DisplayName);
            StringBuilder sb = new StringBuilder();
            sb.AppendFormat("Total: {0}   ·   ↑ Outbound: {1}   ·   ↓ Inbound: {2}",
                ForensicTransferStore.FormatByteSize(a.TotalBytes),
                ForensicTransferStore.FormatByteSize(a.BytesSent),
                ForensicTransferStore.FormatByteSize(a.BytesReceived));
            sb.AppendLine();
            sb.AppendFormat("Sessions: {0:N0}   ·   Blocked: {1:N0}   ·   Countries: {2}",
                a.SessionCount, a.BlockedCount, a.UniqueCountriesCount);
            if (!string.IsNullOrEmpty(a.TopDestinationsSummary))
            {
                sb.AppendLine().Append("Top Endpoints: ").Append(a.TopDestinationsSummary);
            }
            _actorSelectedDetails.Text = sb.ToString();
        }

        private void RenderActorsTreemapCanvasOnly()
        {
            if (_actorsTreemapCanvas == null) return;
            _actorsTreemapCanvas.Children.Clear();

            double w = _actorsTreemapCanvas.ActualWidth;
            double h = _actorsTreemapCanvas.ActualHeight;
            if (w < 40 || h < 40) return;

            List<HeatmapActorBucket> filtered = GetFilteredActors();
            if (filtered.Count == 0)
            {
                bool incSvc = _chkShowServices == null || _chkShowServices.IsChecked == true;
                bool incProc = _chkShowProcesses == null || _chkShowProcesses.IsChecked == true;
                TextBlock emptyTb = WidgetTheme.MakeSingleLineText(
                    (!incSvc && !incProc)
                        ? "Check [✓] Services and/or [✓] Processes above to render usage heatmap tiles."
                        : "0 measured Services/Processes in active window.",
                    12.0, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
                Canvas.SetLeft(emptyTb, 24);
                Canvas.SetTop(emptyTb, 24);
                _actorsTreemapCanvas.Children.Add(emptyTb);
                return;
            }

            int count = Math.Min(20, filtered.Count);
            double[] weights = new double[count];
            double maxRaw = 0.0;
            for (int i = 0; i < count; i++)
            {
                long rawBytes = _actorUseOutboundOnly ? filtered[i].BytesSent : filtered[i].TotalBytes;
                double raw = rawBytes > 0 ? (double)rawBytes : Math.Max(1.0, filtered[i].SessionCount * 64.0);
                if (raw > maxRaw) maxRaw = raw;
                // Damped square-root area weight keeps top consumer dominant while keeping #6-#20 readable
                weights[i] = Math.Max(1.0, Math.Pow(raw, 0.52));
            }

            Rect[] rects = new Rect[count];
            ComputeBinaryTreemap(weights, 0, count, new Rect(6, 6, Math.Max(20, w - 12), Math.Max(20, h - 12)), rects);

            for (int i = 0; i < count; i++)
            {
                HeatmapActorBucket actor = filtered[i];
                Rect r = rects[i];
                if (r.Width < 18 || r.Height < 18) continue;

                long rawBytes = _actorUseOutboundOnly ? actor.BytesSent : actor.TotalBytes;
                double raw = rawBytes > 0 ? (double)rawBytes : Math.Max(0.0, actor.SessionCount * 64.0);
                double t01 = ComputeLogNormalizedIntensity(raw, maxRaw);

                SolidColorBrush fill;
                SolidColorBrush stroke;
                SolidColorBrush fg;
                EvaluateThermalBrushes(t01, actor.BlockedCount > 0 && rawBytes == 0, out fill, out stroke, out fg);

                bool isSel = (_selectedActorBucket != null &&
                              string.Equals(_selectedActorBucket.ActorKey, actor.ActorKey, StringComparison.OrdinalIgnoreCase));

                Border tile = new Border
                {
                    Width = Math.Max(8, r.Width - 4),
                    Height = Math.Max(8, r.Height - 4),
                    Background = fill,
                    BorderBrush = isSel ? WidgetTheme.BrushCyan : stroke,
                    BorderThickness = new Thickness(isSel ? 2.2 : 1.15),
                    CornerRadius = new CornerRadius(5),
                    Padding = new Thickness(7, 5, 7, 5),
                    ClipToBounds = true,
                    Cursor = Cursors.Hand,
                    ToolTip = string.Format("[{0}] {1}\nTotal: {2}  (↑ {3} / ↓ {4})\nSessions: {5:N0}  ·  Blocked: {6}  ·  Countries: {7}\n{8}",
                        actor.IsService ? "SERVICE" : "PROCESS",
                        actor.DisplayName,
                        ForensicTransferStore.FormatByteSize(actor.TotalBytes),
                        ForensicTransferStore.FormatByteSize(actor.BytesSent),
                        ForensicTransferStore.FormatByteSize(actor.BytesReceived),
                        actor.SessionCount,
                        actor.BlockedCount,
                        actor.UniqueCountriesCount,
                        actor.TopDestinationsSummary ?? "")
                };

                StackPanel sp = new StackPanel();
                if (r.Height >= 34 && r.Width >= 64)
                {
                    DockPanel hdr = new DockPanel();
                    Border roleChip = new Border
                    {
                        Background = actor.IsService
                            ? WidgetTheme.FreezeBrush(Color.FromArgb(170, 88, 56, 150))
                            : WidgetTheme.FreezeBrush(Color.FromArgb(165, 16, 86, 128)),
                        BorderBrush = actor.IsService ? WidgetTheme.BrushAmberBright : WidgetTheme.BrushCyan,
                        BorderThickness = new Thickness(0.8),
                        CornerRadius = new CornerRadius(3),
                        Padding = new Thickness(4, 0.5, 4, 0.5),
                        Margin = new Thickness(0, 0, 5, 0),
                        VerticalAlignment = VerticalAlignment.Center
                    };
                    roleChip.Child = WidgetTheme.MakeSingleLineText(
                        actor.IsService ? "SVC" : "PROC",
                        8.4, FontWeights.Bold, WidgetTheme.BrushSoftWhite, WidgetTheme.FontMono);
                    hdr.Children.Add(roleChip);

                    TextBlock nameTb = WidgetTheme.MakeSingleLineText(
                        actor.DisplayName,
                        r.Width >= 140 ? 11.2 : 9.8,
                        FontWeights.Bold,
                        fg,
                        WidgetTheme.FontMono);
                    hdr.Children.Add(nameTb);
                    sp.Children.Add(hdr);
                }

                if (r.Height >= 54 && r.Width >= 75)
                {
                    string mainMetricText = rawBytes > 0
                        ? ForensicTransferStore.FormatByteSize(rawBytes)
                        : (actor.SessionCount.ToString("N0", CultureInfo.InvariantCulture) + " flows");
                    TextBlock byteTb = WidgetTheme.MakeSingleLineText(
                        mainMetricText,
                        r.Width >= 150 ? 12.6 : 10.6,
                        FontWeights.Bold,
                        WidgetTheme.BrushSoftWhite,
                        WidgetTheme.FontMono);
                    byteTb.Margin = new Thickness(0, 3, 0, 1);
                    sp.Children.Add(byteTb);
                }

                if (r.Height >= 76 && r.Width >= 120)
                {
                    string subMetricText = rawBytes > 0
                        ? string.Format("↑ {0}  ·  {1:N0} flows",
                            ForensicTransferStore.FormatByteSize(actor.BytesSent),
                            actor.SessionCount)
                        : "0 B measured payload";
                    sp.Children.Add(WidgetTheme.MakeSingleLineText(
                        subMetricText,
                        9.4,
                        FontWeights.Normal,
                        WidgetTheme.BrushTextSecondary,
                        WidgetTheme.FontMono));
                }

                tile.Child = sp;

                HeatmapActorBucket captured = actor;
                tile.ContextMenu = BuildActorHeatmapContextMenu(captured);
                tile.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
                {
                    _selectedActorBucket = captured;
                    UpdateSelectedActorCard(captured);
                    RenderActorsTreemapCanvasOnly();
                    if (e.ClickCount >= 2 && _pivotToProcessGraph != null)
                    {
                        _pivotToProcessGraph(captured.SamplePid, FormatActorProcessDisplay(captured), captured.ExecutablePath ?? "");
                    }
                };

                Canvas.SetLeft(tile, r.X + 2);
                Canvas.SetTop(tile, r.Y + 2);
                _actorsTreemapCanvas.Children.Add(tile);
            }
        }

        private static void ComputeBinaryTreemap(double[] weights, int start, int endExclusive, Rect bounds, Rect[] output)
        {
            int count = endExclusive - start;
            if (count <= 0) return;
            if (count == 1)
            {
                output[start] = bounds;
                return;
            }

            double total = 0.0;
            for (int i = start; i < endExclusive; i++) total += weights[i];
            if (total <= 0.0) total = count;

            double half = total * 0.5;
            double acc = 0.0;
            int split = start + 1;
            for (int i = start; i < endExclusive - 1; i++)
            {
                acc += weights[i];
                split = i + 1;
                if (acc >= half) break;
            }

            double firstSum = 0.0;
            for (int i = start; i < split; i++) firstSum += weights[i];
            double ratio = Math.Max(0.12, Math.Min(0.88, firstSum / total));

            if (bounds.Width >= bounds.Height)
            {
                double w1 = bounds.Width * ratio;
                ComputeBinaryTreemap(weights, start, split, new Rect(bounds.X, bounds.Y, w1, bounds.Height), output);
                ComputeBinaryTreemap(weights, split, endExclusive, new Rect(bounds.X + w1, bounds.Y, Math.Max(0, bounds.Width - w1), bounds.Height), output);
            }
            else
            {
                double h1 = bounds.Height * ratio;
                ComputeBinaryTreemap(weights, start, split, new Rect(bounds.X, bounds.Y, bounds.Width, h1), output);
                ComputeBinaryTreemap(weights, split, endExclusive, new Rect(bounds.X, bounds.Y + h1, bounds.Width, Math.Max(0, bounds.Height - h1)), output);
            }
        }

        // ====================================================================
        // MODE 3: CREATIVE BLUE-TEAM DEFENDER HEATMAP — EXFILTRATION & PORT x TRUST MATRIX
        // ====================================================================
        private Grid BuildBlueTeamMatrixStage()
        {
            Grid g = new Grid { Visibility = Visibility.Collapsed };
            g.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            Border matrixFrame = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(8, 6, 8, 6)
            };

            ScrollViewer sv = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
            };
            _matrixTableGrid = new Grid();
            sv.Content = _matrixTableGrid;
            matrixFrame.Child = sv;
            SetRow(matrixFrame, 0);
            g.Children.Add(matrixFrame);

            // Bottom Cell Forensic Evidence Inspector
            Border evCard = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 6, 0, 0)
            };

            Grid evGrid = new Grid();
            evGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            evGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel evSp = new StackPanel();
            _matrixEvidenceTitle = WidgetTheme.MakeSingleLineText(
                "BLUE-TEAM VECTOR INSPECTOR — Click any thermal cell above to inspect endpoints, upload ratio, and blocks",
                10.8, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            evSp.Children.Add(_matrixEvidenceTitle);

            _matrixEvidenceBody = new TextBlock
            {
                Text = "Columns highlight risky cleartext ports (80/21), lateral-movement surfaces (RDP/SSH/WinRM, SMB/RPC), custom high C2 ports, non-FVEY jurisdictions, and outbound-heavy exfiltration ratios.",
                FontFamily = WidgetTheme.FontMono,
                FontSize = 10.2,
                Foreground = WidgetTheme.BrushTextSecondary,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 2, 0, 0)
            };
            evSp.Children.Add(_matrixEvidenceBody);
            SetColumn(evSp, 0);
            evGrid.Children.Add(evSp);

            Button inspectBtn = WidgetTheme.MakeTacticalButton("❖ Inspect Actor Lineage", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 3.5, 10, 3.5));
            inspectBtn.VerticalAlignment = VerticalAlignment.Center;
            inspectBtn.Margin = new Thickness(10, 0, 0, 0);
            inspectBtn.Click += delegate
            {
                if (_selectedMatrixRow != null && _pivotToProcessGraph != null)
                {
                    _pivotToProcessGraph(_selectedMatrixRow.SamplePid, FormatActorProcessDisplay(_selectedMatrixRow), _selectedMatrixRow.ExecutablePath ?? "");
                }
            };
            SetColumn(inspectBtn, 1);
            evGrid.Children.Add(inspectBtn);

            evCard.Child = evGrid;
            SetRow(evCard, 1);
            g.Children.Add(evCard);
            return g;
        }

        private void RenderBlueTeamMatrix()
        {
            if (_matrixTableGrid == null) return;
            _matrixTableGrid.Children.Clear();
            _matrixTableGrid.RowDefinitions.Clear();
            _matrixTableGrid.ColumnDefinitions.Clear();

            IList<string> headers = (_latestReport != null && _latestReport.BlueTeamColumnHeaders != null && _latestReport.BlueTeamColumnHeaders.Count == 8)
                ? _latestReport.BlueTeamColumnHeaders
                : (IList<string>)ForensicHeatmapEngine.MatrixColumnNames;

            IList<HeatmapBlueTeamRow> rows = (_latestReport != null && _latestReport.BlueTeamMatrix != null)
                ? _latestReport.BlueTeamMatrix
                : (IList<HeatmapBlueTeamRow>)new List<HeatmapBlueTeamRow>();

            _matrixTableGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(225) });
            for (int c = 0; c < 8; c++)
            {
                _matrixTableGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            }

            // Header Row
            _matrixTableGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            Border actorHdr = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, 1, 1),
                Padding = new Thickness(6, 5, 6, 5),
                Margin = new Thickness(1)
            };
            actorHdr.Child = WidgetTheme.MakeSingleLineText("SERVICE / PROCESS (ACTOR)", 9.6, FontWeights.Bold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            SetRow(actorHdr, 0);
            SetColumn(actorHdr, 0);
            _matrixTableGrid.Children.Add(actorHdr);

            for (int c = 0; c < 8; c++)
            {
                bool highRiskCol = (c == 1 || c == 3 || c == 4 || c == 6 || c == 7);
                Border colHdr = new Border
                {
                    Background = WidgetTheme.BrushHeaderBg,
                    BorderBrush = WidgetTheme.BrushBorder,
                    BorderThickness = new Thickness(0, 0, 0, 1),
                    Padding = new Thickness(4, 5, 4, 5),
                    Margin = new Thickness(1)
                };
                TextBlock ct = WidgetTheme.MakeSingleLineText(
                    headers[c],
                    9.4,
                    FontWeights.Bold,
                    highRiskCol ? WidgetTheme.BrushAmberBright : WidgetTheme.BrushCyan,
                    WidgetTheme.FontMono);
                ct.HorizontalAlignment = HorizontalAlignment.Center;
                colHdr.Child = ct;
                SetRow(colHdr, 0);
                SetColumn(colHdr, c + 1);
                _matrixTableGrid.Children.Add(colHdr);
            }

            if (rows.Count == 0)
            {
                _matrixTableGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                TextBlock empty = WidgetTheme.MakeSingleLineText(
                    "0 measured actor exposure rows in active timeframe.",
                    11.2, FontWeights.Normal, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
                empty.Margin = new Thickness(10, 16, 10, 16);
                SetRow(empty, 1);
                SetColumn(empty, 0);
                SetColumnSpan(empty, 9);
                _matrixTableGrid.Children.Add(empty);
                return;
            }

            int maxRows = Math.Min(18, rows.Count);
            for (int r = 0; r < maxRows; r++)
            {
                HeatmapBlueTeamRow row = rows[r];
                int gridRow = r + 1;
                _matrixTableGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

                Border rowLblBd = new Border
                {
                    Background = WidgetTheme.BrushCardAltBg,
                    BorderBrush = WidgetTheme.BrushBorder,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(3),
                    Padding = new Thickness(6, 4, 6, 4),
                    Margin = new Thickness(1.5)
                };

                DockPanel rowDp = new DockPanel();
                TextBlock tag = WidgetTheme.MakeSingleLineText(
                    row.IsService ? "[SVC]" : "[PRC]",
                    8.8, FontWeights.Bold,
                    row.IsService ? WidgetTheme.BrushAmberBright : WidgetTheme.BrushCyan,
                    WidgetTheme.FontMono);
                tag.Margin = new Thickness(0, 0, 5, 0);
                tag.VerticalAlignment = VerticalAlignment.Center;
                rowDp.Children.Add(tag);

                TextBlock outShort = WidgetTheme.MakeSingleLineText(
                    "↑" + ForensicTransferStore.FormatByteSize(row.BytesSent),
                    8.8, FontWeights.SemiBold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
                outShort.Margin = new Thickness(4, 0, 0, 0);
                outShort.VerticalAlignment = VerticalAlignment.Center;
                DockPanel.SetDock(outShort, Dock.Right);
                rowDp.Children.Add(outShort);

                TextBlock nm = WidgetTheme.MakeSingleLineText(
                    row.ActorDisplay, 10.2, FontWeights.SemiBold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontMono);
                nm.VerticalAlignment = VerticalAlignment.Center;
                rowDp.Children.Add(nm);

                rowLblBd.Child = rowDp;
                rowLblBd.Cursor = Cursors.Hand;
                rowLblBd.ContextMenu = BuildBlueTeamMatrixContextMenu(row, null);
                rowLblBd.ToolTip = row.ActorDisplay + " — Right-click to analyze full process flow or send to World Map / Calendar";
                SetRow(rowLblBd, gridRow);
                SetColumn(rowLblBd, 0);
                _matrixTableGrid.Children.Add(rowLblBd);

                for (int c = 0; c < 8; c++)
                {
                    HeatmapMatrixCell cell = (row.Cells != null && c < row.Cells.Count) ? row.Cells[c] : null;
                    bool hasHit = cell != null && (cell.EventCount > 0 || cell.TotalBytes > 0 || cell.BlockedCount > 0);
                    double t01 = hasHit ? Math.Max(0.14, cell.Intensity01) : 0.0;

                    // Risk vectors shift warmer so anomalies pop visually
                    bool anomalyVector = hasHit && (c == 1 || c == 3 || c == 4 || c == 6 || (c == 7 && (cell.BlockedCount > 0 || cell.UploadRatioPct >= 65.0)));
                    if (anomalyVector && t01 < 0.56) t01 = Math.Min(0.95, 0.56 + t01 * 0.4);

                    SolidColorBrush fill;
                    SolidColorBrush stroke;
                    SolidColorBrush fg;
                    EvaluateThermalBrushes(t01, cell != null && cell.BlockedCount > 0, out fill, out stroke, out fg);

                    bool isSel = (_selectedMatrixRow == row && _selectedMatrixCell == cell && hasHit);
                    if (_selectedMatrixCell == null && hasHit)
                    {
                        _selectedMatrixRow = row;
                        _selectedMatrixCell = cell;
                        isSel = true;
                    }

                    string cellText = "—";
                    if (hasHit)
                    {
                        if (c == 7)
                        {
                            cellText = cell.BlockedCount > 0
                                ? (cell.BlockedCount + " BLK")
                                : (Math.Round(cell.UploadRatioPct, 0).ToString(CultureInfo.InvariantCulture) + "% ↑");
                        }
                        else if (cell.TotalBytes > 0)
                        {
                            cellText = ForensicTransferStore.FormatByteSize(cell.TotalBytes);
                        }
                        else
                        {
                            cellText = cell.EventCount + " fl";
                        }
                    }

                    Border cellBd = new Border
                    {
                        Background = fill,
                        BorderBrush = isSel ? WidgetTheme.BrushCyan : stroke,
                        BorderThickness = new Thickness(isSel ? 1.9 : 1.0),
                        CornerRadius = new CornerRadius(3),
                        Padding = new Thickness(4, 4, 4, 4),
                        Margin = new Thickness(1.5),
                        Cursor = hasHit ? Cursors.Hand : Cursors.Arrow,
                        ToolTip = hasHit
                            ? string.Format("{0}  x  {1}\nEvents: {2} (Blocked: {3})  ·  Total: {4} (↑ {5} / ↓ {6} · {7:0}% ↑)\nEndpoints: {8}",
                                row.ActorDisplay,
                                headers[c],
                                cell.EventCount,
                                cell.BlockedCount,
                                ForensicTransferStore.FormatByteSize(cell.TotalBytes),
                                ForensicTransferStore.FormatByteSize(cell.BytesSent),
                                ForensicTransferStore.FormatByteSize(cell.BytesReceived),
                                cell.UploadRatioPct,
                                !string.IsNullOrEmpty(cell.EvidenceSummary) ? cell.EvidenceSummary : "—")
                            : (row.ActorDisplay + " x " + headers[c] + " — 0 activity")
                    };

                    TextBlock cellTb = WidgetTheme.MakeSingleLineText(
                        cellText,
                        9.8,
                        hasHit ? FontWeights.Bold : FontWeights.Normal,
                        hasHit ? fg : WidgetTheme.BrushTextMuted,
                        WidgetTheme.FontMono);
                    cellTb.HorizontalAlignment = HorizontalAlignment.Center;
                    cellBd.Child = cellTb;

                    if (hasHit)
                    {
                        HeatmapBlueTeamRow capRow = row;
                        HeatmapMatrixCell capCell = cell;
                        cellBd.ContextMenu = BuildBlueTeamMatrixContextMenu(capRow, capCell);
                        cellBd.MouseLeftButtonDown += delegate
                        {
                            _selectedMatrixRow = capRow;
                            _selectedMatrixCell = capCell;
                            UpdateMatrixEvidenceFooter();
                            RenderBlueTeamMatrix();
                        };
                    }

                    SetRow(cellBd, gridRow);
                    SetColumn(cellBd, c + 1);
                    _matrixTableGrid.Children.Add(cellBd);
                }
            }

            UpdateMatrixEvidenceFooter();
        }

        private void UpdateMatrixEvidenceFooter()
        {
            if (_matrixEvidenceTitle == null || _matrixEvidenceBody == null) return;
            if (_selectedMatrixRow == null || _selectedMatrixCell == null)
            {
                _matrixEvidenceTitle.Text = "BLUE-TEAM VECTOR INSPECTOR — Click any active matrix cell above";
                _matrixEvidenceBody.Text = "0 active anomalies selected.";
                return;
            }

            _matrixEvidenceTitle.Text = string.Format("[{0}] {1}   ×   VECTOR: {2}",
                _selectedMatrixRow.IsService ? "SERVICE" : "PROCESS",
                _selectedMatrixRow.ActorDisplay,
                _selectedMatrixCell.ColumnTitle);

            _matrixEvidenceBody.Text = string.Format(
                "Events: {0:N0} (Blocked: {1:N0})   ·   ↑ Outbound: {2}   ·   ↓ Inbound: {3}   ·   Upload Ratio: {4:0.0}%   ·   Observed Endpoints: {5}",
                _selectedMatrixCell.EventCount,
                _selectedMatrixCell.BlockedCount,
                ForensicTransferStore.FormatByteSize(_selectedMatrixCell.BytesSent),
                ForensicTransferStore.FormatByteSize(_selectedMatrixCell.BytesReceived),
                _selectedMatrixCell.UploadRatioPct,
                !string.IsNullOrEmpty(_selectedMatrixCell.EvidenceSummary) ? _selectedMatrixCell.EvidenceSummary : "—");
        }

        // ====================================================================
        // QUERY EXECUTION, REPORT BINDING & POPOUT FULL SCREEN
        // ====================================================================
        private void SelectHeatmapWindowPreset(string preset, bool triggerQuery)
        {
            _activeWindowPreset = string.IsNullOrEmpty(preset) ? "12h" : preset;
            WidgetTheme.SyncForensicsTimeframePresets(_windowPresetBtns, _activeWindowPreset);

            _suppressTimeframeBoxEditEvents = true;
            try
            {
                if (string.Equals(_activeWindowPreset, "All", StringComparison.OrdinalIgnoreCase))
                {
                    _fromDateBox.Text = "";
                    _fromTimeBox.Text = "";
                    _toDateBox.Text = "";
                    _toTimeBox.Text = "";
                    if (triggerQuery) ExecuteQueryNow();
                    return;
                }

                UserDisplaySettings disp = UserDisplaySettings.Current;
                DateTime endUtc = DateTime.UtcNow;
                DateTime endDisp = disp.ConvertUtcToDisplayZone(endUtc);
                DateTime startDisp = WidgetTheme.ComputeRelativePresetStartDisp(disp, _activeWindowPreset, endUtc);

                string fmt = string.IsNullOrEmpty(disp.DateFormatPattern) ? UserDisplaySettings.DefaultDateFormatPattern : disp.DateFormatPattern;
                _fromDateBox.Text = startDisp.ToString(fmt, CultureInfo.InvariantCulture);
                _fromTimeBox.Text = startDisp.ToString("HH:mm:ss", CultureInfo.InvariantCulture);
                _toDateBox.Text = endDisp.ToString(fmt, CultureInfo.InvariantCulture);
                _toTimeBox.Text = endDisp.ToString("HH:mm:ss", CultureInfo.InvariantCulture);
            }
            finally
            {
                _suppressTimeframeBoxEditEvents = false;
            }
            if (triggerQuery) ExecuteQueryNow();
        }

        public void ExecuteQueryNow()
        {
            if (_requestQueryBackend == null) return;
            if (!string.Equals(_activeWindowPreset, "Custom", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(_activeWindowPreset, "All", StringComparison.OrdinalIgnoreCase))
            {
                SelectHeatmapWindowPreset(_activeWindowPreset, false);
            }

            UserDisplaySettings disp = UserDisplaySettings.Current;
            string startIso = "";
            string endIso = "";

            DateTime parsedStartUtc;
            bool hasFrom = !string.IsNullOrWhiteSpace(_fromDateBox.Text) || !string.IsNullOrWhiteSpace(_fromTimeBox.Text);
            if (hasFrom)
            {
                if (!disp.TryParseQueryBoundaryUtc(_fromDateBox.Text, _fromTimeBox.Text, false, null, out parsedStartUtc))
                {
                    if (_setFooterNotice != null)
                        _setFooterNotice("Invalid From Date/Time — use active date format (" + disp.FormatDate(DateTime.UtcNow) + ") and HH:MM[:SS].");
                    return;
                }
                startIso = parsedStartUtc.ToString("o", CultureInfo.InvariantCulture);
            }

            DateTime parsedEndUtc;
            bool hasTo = !string.IsNullOrWhiteSpace(_toDateBox.Text) || !string.IsNullOrWhiteSpace(_toTimeBox.Text);
            if (hasTo)
            {
                DateTime? refDay = null;
                if (hasFrom && !string.IsNullOrWhiteSpace(_fromDateBox.Text) && string.IsNullOrWhiteSpace(_toDateBox.Text))
                {
                    DateTime tmpUtc;
                    if (DateTime.TryParse(startIso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out tmpUtc))
                    {
                        refDay = disp.ConvertUtcToDisplayZone(tmpUtc).Date;
                    }
                }
                if (!disp.TryParseQueryBoundaryUtc(_toDateBox.Text, _toTimeBox.Text, true, refDay, out parsedEndUtc))
                {
                    if (_setFooterNotice != null)
                        _setFooterNotice("Invalid To Date/Time — use active date format (" + disp.FormatDate(DateTime.UtcNow) + ") and HH:MM[:SS].");
                    return;
                }
                endIso = parsedEndUtc.ToString("o", CultureInfo.InvariantCulture);
            }

            string q = (_searchFilterBox.Text ?? "").Trim();
            _requestQueryBackend(startIso, endIso, q, disp.UseLocalTimezone);
        }

        public void ApplyReport(ForensicHeatmapReport rep)
        {
            if (rep == null) return;
            _latestReport = rep;

            if (_tzBadgeText != null)
            {
                _tzBadgeText.Text = UserDisplaySettings.Current.TimezoneShortBadge;
            }

            int cCount = rep.Countries != null ? rep.Countries.Count : 0;
            int aCount = rep.Actors != null ? rep.Actors.Count : 0;
            if (_kpiCountriesVal != null) _kpiCountriesVal.Text = cCount.ToString("N0", CultureInfo.InvariantCulture);
            if (_kpiOutboundVal != null) _kpiOutboundVal.Text = ForensicTransferStore.FormatByteSize(rep.TotalBytesSent);
            if (_kpiTotalVal != null) _kpiTotalVal.Text = ForensicTransferStore.FormatByteSize(rep.TotalBytesCombined);
            if (_kpiActorsVal != null) _kpiActorsVal.Text = aCount.ToString("N0", CultureInfo.InvariantCulture);
            if (_kpiLanVal != null) _kpiLanVal.Text = ForensicTransferStore.FormatByteSize(rep.LocalLanBytes);

            // Auto-align calendar to most recent active day if current month has no data yet
            if (rep.CalendarDays != null && rep.CalendarDays.Count > 0)
            {
                bool currentSelectedExists = false;
                HeatmapDayBucket newest = null;
                for (int i = 0; i < rep.CalendarDays.Count; i++)
                {
                    HeatmapDayBucket d = rep.CalendarDays[i];
                    if (d == null) continue;
                    if (string.Equals(d.DateKey, _selectedCalendarDateKey, StringComparison.OrdinalIgnoreCase))
                        currentSelectedExists = true;
                    if (newest == null || string.CompareOrdinal(d.DateKey, newest.DateKey) > 0)
                        newest = d;
                }
                if (!currentSelectedExists && newest != null)
                {
                    _selectedCalendarDateKey = newest.DateKey;
                    DateTime parsed;
                    if (DateTime.TryParseExact(newest.DateKey, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out parsed))
                    {
                        _displayedMonthFirstDay = new DateTime(parsed.Year, parsed.Month, 1);
                    }
                }
            }

            RenderActiveHeatmapStage();

            if (_popoutHeatmapControl != null && _activePopoutWin != null && _activePopoutWin.IsVisible)
            {
                _popoutHeatmapControl.ApplyReport(rep);
            }
        }

        private void RenderActiveHeatmapStage()
        {
            string winNote = (_latestReport != null && !string.IsNullOrEmpty(_latestReport.WindowSummary))
                ? _latestReport.WindowSummary
                : "All Recorded Forensic Telemetry";

            if (_activeModeIndex == 0)
            {
                if (_stageTitleText != null) _stageTitleText.Text = "WORLD COUNTRY CALLOUTS HEATMAP";
                if (_stageSubtitleText != null) _stageSubtitleText.Text = "Sovereign destination outlines shaded by measured web/IP/domain callouts  ·  " + winNote;
                RenderWorldCountryMap();
            }
            else if (_activeModeIndex == 1)
            {
                if (_stageTitleText != null) _stageTitleText.Text = "CALENDAR DAILY OUTBOUND USAGE & 24-HOUR BREAKDOWN";
                if (_stageSubtitleText != null) _stageSubtitleText.Text = "Click any calendar day to inspect its 24-hour (00:00–23:00) hourly data usage heatmap  ·  " + winNote;
                RenderCalendarAndHourly();
            }
            else if (_activeModeIndex == 2)
            {
                if (_stageTitleText != null) _stageTitleText.Text = "SERVICES & PROCESSES DATA USAGE HEATMAP";
                if (_stageSubtitleText != null) _stageSubtitleText.Text = "Proportional usage treemap — toggle [✓] Services and [✓] Processes to isolate roles  ·  " + winNote;
                RenderActorsHeatmap();
            }
            else
            {
                if (_stageTitleText != null) _stageTitleText.Text = "BLUE-TEAM EXFILTRATION & PORT × TRUST SURFACE MATRIX";
                if (_stageSubtitleText != null) _stageSubtitleText.Text = "Cross-correlates Services & Processes against cleartext, remote-admin, SMB/RPC, custom C2 ports, foreign geos & upload ratios";
                RenderBlueTeamMatrix();
            }
        }

        public LiveMapPopoutWindow OpenPopoutHeatmapWindow()
        {
            if (_activePopoutWin != null && _activePopoutWin.IsVisible)
            {
                _activePopoutWin.Activate();
                return _activePopoutWin;
            }

            _popoutHeatmapControl = new ForensicHeatmapsWorkspaceControl(
                _requestQueryBackend,
                _pivotToProcessGraph,
                _setFooterNotice,
                true);
            _popoutHeatmapControl.SelectHeatmapMode(_activeModeIndex);
            if (_latestReport != null)
            {
                _popoutHeatmapControl.ApplyReport(_latestReport);
            }

            _activePopoutWin = new LiveMapPopoutWindow(
                AppDomain.CurrentDomain.BaseDirectory,
                "Forensics — Data & Threat Heatmaps",
                null,
                _popoutHeatmapControl,
                delegate(bool manual)
                {
                    ExecuteQueryNow();
                },
                null,
                true);
            _activePopoutWin.Closed += delegate
            {
                _activePopoutWin = null;
                _popoutHeatmapControl = null;
            };
            _activePopoutWin.Show();
            return _activePopoutWin;
        }

        // ====================================================================
        // THERMAL COLOR RAMP & WORLD VECTOR COUNTRY OUTLINES
        // ====================================================================
        private static double ComputeLogNormalizedIntensity(double value, double maxVal)
        {
            if (value <= 0.0 || maxVal <= 0.0) return 0.0;
            double num = Math.Log10(1.0 + value);
            double den = Math.Log10(1.0 + Math.Max(1.0, maxVal));
            if (den <= 0.00001) return 0.0;
            double r = num / den;
            if (r < 0.08) r = 0.08;
            if (r > 1.0) r = 1.0;
            return r;
        }

        private static void EvaluateThermalBrushes(
            double t01,
            bool forceAlertCrimson,
            out SolidColorBrush fill,
            out SolidColorBrush stroke,
            out SolidColorBrush textFg)
        {
            if (forceAlertCrimson && t01 > 0.0)
            {
                fill = WidgetTheme.FreezeBrush(Color.FromRgb(126, 26, 42));
                stroke = WidgetTheme.FreezeBrush(Color.FromRgb(232, 82, 98));
                textFg = WidgetTheme.BrushSoftWhite;
                return;
            }

            if (t01 <= 0.0001)
            {
                fill = WidgetTheme.FreezeBrush(Color.FromRgb(14, 23, 36));
                stroke = WidgetTheme.FreezeBrush(Color.FromRgb(35, 54, 76));
                textFg = WidgetTheme.BrushTextMuted;
                return;
            }

            Color cFill;
            Color cStroke;
            if (t01 < 0.28)
            {
                double u = t01 / 0.28;
                cFill = LerpColor(Color.FromRgb(15, 52, 80), Color.FromRgb(18, 92, 126), u);
                cStroke = LerpColor(Color.FromRgb(38, 134, 182), Color.FromRgb(54, 182, 224), u);
            }
            else if (t01 < 0.54)
            {
                double u = (t01 - 0.28) / 0.26;
                cFill = LerpColor(Color.FromRgb(18, 92, 126), Color.FromRgb(22, 114, 84), u);
                cStroke = LerpColor(Color.FromRgb(54, 182, 224), Color.FromRgb(58, 196, 144), u);
            }
            else if (t01 < 0.78)
            {
                double u = (t01 - 0.54) / 0.24;
                cFill = LerpColor(Color.FromRgb(104, 84, 22), Color.FromRgb(148, 86, 22), u);
                cStroke = LerpColor(Color.FromRgb(218, 172, 54), Color.FromRgb(236, 144, 48), u);
            }
            else
            {
                double u = Math.Min(1.0, (t01 - 0.78) / 0.22);
                cFill = LerpColor(Color.FromRgb(148, 72, 26), Color.FromRgb(168, 34, 52), u);
                cStroke = LerpColor(Color.FromRgb(236, 124, 54), Color.FromRgb(238, 84, 98), u);
            }

            fill = WidgetTheme.FreezeBrush(cFill);
            stroke = WidgetTheme.FreezeBrush(cStroke);
            textFg = WidgetTheme.BrushSoftWhite;
        }

        private static Color LerpColor(Color a, Color b, double t)
        {
            if (t < 0.0) t = 0.0;
            if (t > 1.0) t = 1.0;
            return Color.FromRgb(
                (byte)Math.Round(a.R + (b.R - a.R) * t),
                (byte)Math.Round(a.G + (b.G - a.G) * t),
                (byte)Math.Round(a.B + (b.B - a.B) * t));
        }

        private static Point ResolveCountryCentroid(string cc, int indexFallback)
        {
            Point pt;
            if (!string.IsNullOrEmpty(cc) && CountryCentroids.TryGetValue(cc, out pt))
            {
                return pt;
            }
            double lon = -120.0 + ((indexFallback * 47) % 260);
            double lat = -25.0 + ((indexFallback * 29) % 75);
            return new Point(lon, lat);
        }

        private static Dictionary<string, Point> BuildCountryCentroids()
        {
            Dictionary<string, Point> d = new Dictionary<string, Point>(StringComparer.OrdinalIgnoreCase);
            d["US"] = new Point(-98.5, 39.5);
            d["CA"] = new Point(-106.0, 56.0);
            d["MX"] = new Point(-102.5, 23.6);
            d["CU"] = new Point(-79.5, 21.8);
            d["PA"] = new Point(-80.0, 8.6);
            d["CR"] = new Point(-84.0, 9.9);
            d["DO"] = new Point(-70.2, 18.9);
            d["CO"] = new Point(-74.3, 4.6);
            d["VE"] = new Point(-66.6, 6.5);
            d["EC"] = new Point(-78.5, -1.8);
            d["PE"] = new Point(-75.0, -9.2);
            d["BR"] = new Point(-52.0, -10.8);
            d["BO"] = new Point(-64.5, -16.5);
            d["CL"] = new Point(-71.0, -33.5);
            d["AR"] = new Point(-64.0, -34.6);
            d["UY"] = new Point(-56.0, -33.0);
            d["IS"] = new Point(-19.0, 64.9);
            d["IE"] = new Point(-8.2, 53.3);
            d["GB"] = new Point(-2.2, 54.0);
            d["PT"] = new Point(-8.2, 39.5);
            d["ES"] = new Point(-3.7, 40.3);
            d["FR"] = new Point(2.3, 46.6);
            d["BE"] = new Point(4.5, 50.8);
            d["NL"] = new Point(5.3, 52.2);
            d["LU"] = new Point(6.1, 49.8);
            d["DE"] = new Point(10.4, 51.2);
            d["DK"] = new Point(9.5, 56.1);
            d["NO"] = new Point(9.5, 61.5);
            d["SE"] = new Point(15.5, 62.0);
            d["FI"] = new Point(26.0, 64.0);
            d["CH"] = new Point(8.2, 46.8);
            d["AT"] = new Point(14.5, 47.6);
            d["IT"] = new Point(12.6, 42.6);
            d["PL"] = new Point(19.1, 52.0);
            d["CZ"] = new Point(15.5, 49.8);
            d["SK"] = new Point(19.7, 48.7);
            d["HU"] = new Point(19.5, 47.2);
            d["RO"] = new Point(25.0, 45.9);
            d["BG"] = new Point(25.5, 42.7);
            d["RS"] = new Point(20.9, 44.0);
            d["HR"] = new Point(16.0, 45.2);
            d["GR"] = new Point(22.0, 39.1);
            d["UA"] = new Point(31.2, 48.5);
            d["BY"] = new Point(28.0, 53.7);
            d["LT"] = new Point(23.9, 55.3);
            d["LV"] = new Point(24.6, 56.9);
            d["EE"] = new Point(25.0, 58.6);
            d["RU"] = new Point(92.0, 61.5);
            d["TR"] = new Point(35.2, 39.0);
            d["IL"] = new Point(34.9, 31.5);
            d["SA"] = new Point(45.0, 24.0);
            d["AE"] = new Point(54.3, 24.3);
            d["QA"] = new Point(51.2, 25.3);
            d["KW"] = new Point(47.5, 29.3);
            d["IQ"] = new Point(43.7, 33.2);
            d["IR"] = new Point(53.7, 32.4);
            d["KZ"] = new Point(67.0, 48.0);
            d["UZ"] = new Point(64.5, 41.4);
            d["MA"] = new Point(-7.1, 31.8);
            d["DZ"] = new Point(2.6, 28.0);
            d["TN"] = new Point(9.5, 34.0);
            d["EG"] = new Point(30.8, 26.8);
            d["NG"] = new Point(8.7, 9.1);
            d["GH"] = new Point(-1.0, 7.9);
            d["ET"] = new Point(39.5, 9.1);
            d["KE"] = new Point(37.9, 0.2);
            d["TZ"] = new Point(34.9, -6.4);
            d["ZA"] = new Point(24.5, -29.0);
            d["PK"] = new Point(69.3, 30.4);
            d["IN"] = new Point(78.9, 21.5);
            d["BD"] = new Point(90.3, 23.7);
            d["LK"] = new Point(80.7, 7.9);
            d["TH"] = new Point(100.9, 15.8);
            d["VN"] = new Point(106.3, 16.0);
            d["MY"] = new Point(102.0, 4.2);
            d["SG"] = new Point(103.8, 1.35);
            d["ID"] = new Point(114.0, -2.5);
            d["PH"] = new Point(122.0, 12.8);
            d["CN"] = new Point(104.2, 35.8);
            d["HK"] = new Point(114.2, 22.3);
            d["TW"] = new Point(121.0, 23.7);
            d["MN"] = new Point(103.8, 46.8);
            d["KR"] = new Point(127.8, 36.4);
            d["KP"] = new Point(127.1, 40.0);
            d["JP"] = new Point(138.3, 36.5);
            d["AU"] = new Point(133.8, -25.3);
            d["NZ"] = new Point(173.0, -41.5);
            return d;
        }

        private static CountryPolyDef[] BuildWorldPolygonDefinitions()
        {
            return new CountryPolyDef[]
            {
                // North & Central America
                new CountryPolyDef("CA", "Canada", new double[] { -141,60, -141,69, -124,70, -96,71, -80,68, -64,60, -55,52, -62,45, -75,45, -83,43, -95,49, -123,49, -130,55 }),
                new CountryPolyDef("US", "United States (Alaska)", new double[] { -166,60, -162,70, -141,70, -141,60, -152,58, -162,55 }),
                new CountryPolyDef("US", "United States", new double[] { -124.5,48.5, -95,49, -83,45, -75,45, -67,47, -70,41, -76,35, -81,25.5, -84,30, -90,29, -97,26, -106,31.5, -117,32.5, -124,40 }),
                new CountryPolyDef("GL", "Greenland", new double[] { -52,60, -56,72, -38,81, -18,76, -24,69, -43,60 }),
                new CountryPolyDef("MX", "Mexico", new double[] { -117,32.5, -106,31.5, -97,26, -96,19, -90,21, -87,21, -88,17.5, -93,15, -104,19, -112,28 }),
                new CountryPolyDef("CU", "Cuba", new double[] { -85,22, -79,23, -74,20, -82,21 }),
                new CountryPolyDef("PA", "Central America", new double[] { -91,15.5, -84,15.5, -83,10, -77.5,8, -80,7.5, -86,11, -90,14 }),

                // South America
                new CountryPolyDef("CO", "Colombia", new double[] { -78,8, -72,11.5, -67,2, -70,-4, -76,-1, -79,2 }),
                new CountryPolyDef("VE", "Venezuela", new double[] { -72,11, -61,10, -60,5, -67,2 }),
                new CountryPolyDef("PE", "Peru", new double[] { -81,-4, -76,-1, -70,-4, -69,-13, -71,-18, -77,-12 }),
                new CountryPolyDef("BR", "Brazil", new double[] { -70,-4, -67,2, -60,4, -50,1.5, -35,-6, -38,-14, -42,-23, -49,-29, -54,-33, -58,-22, -65,-11 }),
                new CountryPolyDef("BO", "Bolivia", new double[] { -69,-11, -58,-17, -58,-22, -68,-22, -69,-17 }),
                new CountryPolyDef("CL", "Chile", new double[] { -71,-18, -68,-23, -70,-38, -73,-53, -75,-46, -72,-30 }),
                new CountryPolyDef("AR", "Argentina", new double[] { -68,-22, -58,-22, -54,-27, -57,-38, -65,-45, -68,-54, -72,-50, -70,-36 }),

                // Europe
                new CountryPolyDef("IS", "Iceland", new double[] { -24,64, -22,66.5, -14,66, -15,63.5 }),
                new CountryPolyDef("IE", "Ireland", new double[] { -10.3,51.6, -9.8,54.4, -6.0,54.6, -6.2,52.1 }),
                new CountryPolyDef("GB", "United Kingdom", new double[] { -5.8,50.1, -5.2,58.5, -1.8,57.6, 1.7,52.6, 1.3,51.1, -3.2,50.5 }),
                new CountryPolyDef("PT", "Portugal", new double[] { -9.5,37, -8.8,42, -6.4,41.5, -7.4,37.2 }),
                new CountryPolyDef("ES", "Spain", new double[] { -9.2,43.5, -1.8,43.4, 3.2,42.4, 0.2,38.8, -5.6,36.0, -7.4,37.2, -6.4,41.5, -8.8,42 }),
                new CountryPolyDef("FR", "France", new double[] { -4.6,48.4, 2.5,51.0, 7.6,48.9, 6.9,45.8, 7.4,43.7, 3.2,42.5, -1.8,43.4, -1.5,47.2 }),
                new CountryPolyDef("NL", "Netherlands & Belgium", new double[] { 2.6,51.1, 4.8,53.3, 7.1,53.2, 6.2,50.0, 3.4,49.8 }),
                new CountryPolyDef("DE", "Germany", new double[] { 6.1,51.0, 8.6,54.8, 14.2,53.9, 14.8,51.0, 12.9,48.5, 10.2,47.4, 7.6,47.6 }),
                new CountryPolyDef("CH", "Switzerland & Austria", new double[] { 6.1,46.2, 10.2,47.5, 16.9,48.2, 16.2,46.6, 9.0,45.9 }),
                new CountryPolyDef("IT", "Italy", new double[] { 7.2,45.8, 13.6,46.5, 14.0,42.5, 18.4,40.2, 15.8,38.0, 12.2,41.8, 9.0,44.4 }),
                new CountryPolyDef("NO", "Norway", new double[] { 5,59, 6,63, 16,69, 29,71, 29,69, 13,64, 11,59 }),
                new CountryPolyDef("SE", "Sweden", new double[] { 11.5,58.5, 14,64, 22,68, 24,66, 18,59, 14,55.5 }),
                new CountryPolyDef("FI", "Finland", new double[] { 21,60.5, 22,65, 25,69, 30,69, 31,62.5, 25,60 }),
                new CountryPolyDef("PL", "Poland", new double[] { 14.3,53.9, 19.0,54.5, 23.6,54.1, 23.9,50.4, 19.0,49.3, 15.0,51.0 }),
                new CountryPolyDef("CZ", "Central Europe", new double[] { 12.2,50.2, 18.8,49.6, 22.5,48.2, 22.6,46.2, 16.5,46.8, 13.5,48.8 }),
                new CountryPolyDef("RO", "Romania & Balkans", new double[] { 16.0,46.2, 22.8,48.0, 29.6,45.2, 28.0,42.0, 20.0,41.5, 15.5,44.5 }),
                new CountryPolyDef("GR", "Greece", new double[] { 20.0,40.8, 26.2,41.3, 24.0,37.8, 22.0,36.8 }),
                new CountryPolyDef("UA", "Ukraine", new double[] { 22.5,48.6, 24.0,51.6, 33.5,52.2, 40.0,49.5, 38.5,47.1, 33.5,45.2, 29.6,45.4 }),
                new CountryPolyDef("BY", "Belarus & Baltics", new double[] { 21.0,55.5, 24.5,59.4, 28.2,59.2, 31.5,54.0, 30.5,51.6, 23.6,52.0 }),

                // Eurasia & Middle East
                new CountryPolyDef("RU", "Russia", new double[] { 28.5,59.5, 34,69, 60,70, 95,74, 140,72, 176,66, 162,56, 140,54, 134,44, 130,48, 118,50, 92,50, 74,54, 52,51, 46,43, 39,47, 34,52 }),
                new CountryPolyDef("KZ", "Kazakhstan", new double[] { 47,47, 54,51, 74,54, 86,49, 80,43, 66,41, 53,42 }),
                new CountryPolyDef("TR", "Turkey", new double[] { 26.5,41.6, 42.5,41.5, 44.5,37.5, 36.2,36.6, 27.0,36.8 }),
                new CountryPolyDef("IL", "Israel & Levant", new double[] { 34.4,31.2, 35.8,33.4, 36.6,36.2, 38.5,33.0, 35.2,29.6 }),
                new CountryPolyDef("SA", "Saudi Arabia", new double[] { 35.2,29.4, 46.5,30.0, 51.0,24.5, 55.5,22.0, 52.0,16.5, 43.0,16.8, 39.0,21.5 }),
                new CountryPolyDef("AE", "UAE & Gulf", new double[] { 51.2,24.2, 56.3,26.0, 59.5,22.5, 55.0,20.0 }),
                new CountryPolyDef("IQ", "Iraq", new double[] { 39.0,32.5, 42.5,37.2, 46.0,35.2, 48.2,30.0, 44.0,29.5 }),
                new CountryPolyDef("IR", "Iran", new double[] { 44.5,38.5, 54.0,37.5, 61.5,35.5, 61.8,25.4, 56.5,27.0, 48.5,30.2 }),

                // Africa
                new CountryPolyDef("MA", "Morocco & Algeria", new double[] { -13,27.5, -6,35.8, 8.5,37.0, 11.5,33.0, 9.5,23.0, -5,25.0 }),
                new CountryPolyDef("EG", "Egypt & Libya", new double[] { 10.5,32.5, 25.0,31.6, 34.5,31.2, 36.0,22.0, 25.0,22.0, 12.0,23.0 }),
                new CountryPolyDef("NG", "West Africa / Nigeria", new double[] { -16,15, -4,16, 14,13.5, 14,4.5, 4,6.2, -8,4.8, -16,11 }),
                new CountryPolyDef("ET", "East Africa / Ethiopia", new double[] { 34,15, 43,12, 51,11.5, 45,2, 35,4 }),
                new CountryPolyDef("KE", "Kenya & Tanzania", new double[] { 30,2, 41,2, 40,-10.5, 30,-10 }),
                new CountryPolyDef("CD", "Central Africa", new double[] { 12,5, 30,4, 30,-11, 22,-12, 12,-6 }),
                new CountryPolyDef("ZA", "Southern Africa", new double[] { 12,-17, 35,-17, 33,-26, 28,-33.8, 18.4,-34.2, 15,-24 }),
                new CountryPolyDef("MG", "Madagascar", new double[] { 44,-16, 49.5,-12.5, 50,-20, 45,-25.2, 43.5,-22 }),

                // South, East & Southeast Asia + Oceania
                new CountryPolyDef("PK", "Pakistan", new double[] { 61.5,25.5, 67,32, 74,36, 75,31, 70,24.5 }),
                new CountryPolyDef("IN", "India", new double[] { 69,23.5, 75,34, 80,30, 89,27, 95,27.5, 88,22, 80,13, 77.5,8.2, 73,16 }),
                new CountryPolyDef("BD", "Bangladesh & Myanmar", new double[] { 89,25.5, 97,28, 100,20, 98,12, 93,19, 89,22 }),
                new CountryPolyDef("TH", "Thailand & Vietnam", new double[] { 98.5,20.5, 105.5,22.5, 109,16, 106.5,9, 100,13 }),
                new CountryPolyDef("MY", "Malaysia & Singapore", new double[] { 100,6.8, 103.5,6.0, 104.2,1.3, 101.2,2.8 }),
                new CountryPolyDef("ID", "Indonesia (Sumatra & Java)", new double[] { 95.5,5.5, 105.5,-5.5, 114.5,-8.2, 106,-7.5, 98,1.5 }),
                new CountryPolyDef("ID", "Indonesia (Borneo)", new double[] { 109,2, 117.5,6.5, 118.5,-2.5, 111,-3.2 }),
                new CountryPolyDef("PH", "Philippines", new double[] { 120,18.2, 123,14.5, 126,7.0, 122,6.8, 119.8,14.5 }),
                new CountryPolyDef("CN", "China", new double[] { 75,39, 86,48, 96,43, 112,44, 120,51, 133,48, 124,40, 122,31, 117,23.5, 108,21.5, 98,25, 89,28, 79,32 }),
                new CountryPolyDef("MN", "Mongolia", new double[] { 88,49, 102,51, 118,49.5, 116,44, 96,43.5 }),
                new CountryPolyDef("TW", "Taiwan", new double[] { 120.2,22.5, 121.6,25.2, 121.9,23.6, 120.8,21.9 }),
                new CountryPolyDef("KR", "Korea", new double[] { 125.0,40.2, 129.5,41.5, 129.4,35.1, 126.3,34.6 }),
                new CountryPolyDef("JP", "Japan", new double[] { 130.5,31.5, 136.5,36.8, 141.2,41.5, 145.0,43.5, 141.0,36.5, 134.5,33.5 }),
                new CountryPolyDef("AU", "Australia", new double[] { 114,-22, 123,-16.5, 131,-12, 136,-12.5, 142.5,-11, 150,-22.5, 153.5,-28, 150,-37.5, 141,-38, 131,-32, 115.5,-34.5 }),
                new CountryPolyDef("NZ", "New Zealand", new double[] { 167,-46, 173,-40.8, 178,-37.5, 175,-41.8, 170.5,-45.8 })
            };
        }
    }
}
