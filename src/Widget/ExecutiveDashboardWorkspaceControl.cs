using System;
using System.Collections.Generic;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    /// <summary>
    /// v6.2.1 Customizable LIVE &amp; Timeframe-Focused Analyst &amp; Forensics Main Dashboard:
    /// - Timeframe selector: LIVE (Active Now — default), 24 Hours, 48 Hours, 72 Hours, 1 Week, 1 Month,
    ///   and Custom Date Range with click-and-select dark popup From / To calendars.
    /// - Smooth 1:1 pixel dragging &amp; resizing with neighbor-aware magnetic edge snapping and full-bleed
    ///   viewport border snapping (panels expand cleanly to fill 100% of Dashboard width and height).
    /// - Dashboard-only automatic proportional auto-resize when MainWidgetWindow is resized.
    /// - Hero layout: Global World Map (largest window) + Process &amp; Service Flow Map (second largest window).
    /// - Adaptive Data Usage Heatmap: Per-Connection Live Heatmap in LIVE mode, and Time-Slice + Top-Connection
    ///   Thermal Heatmap across 24h / 48h / 72h / 1w / 1m / Custom Date Ranges.
    /// - Cached Natural Earth vector geometries &amp; static frozen brushes for zero memory/GC churn.
    /// </summary>
    public sealed class ExecutiveDashboardWorkspaceControl : Grid
    {
        public const string PanelKpiPulse = "kpi_pulse";
        public const string PanelWorldMap = "world_map";
        public const string PanelProcessFlow = "process_flow";
        public const string PanelDataHeatmap = "data_heatmap";
        public const string PanelThreatLedger = "threat_ledger";
        public const string PanelDomainInfra = "domain_infra";
        public const string PanelSandboxPulse = "sandbox_vault";

        public const double GridGapPx = 8.0;
        public const double MagneticEdgeSnapPx = 22.0;
        private const double MinPanelWidthPx = 210.0;
        private const double MinPanelHeightPx = 92.0;

        // Static frozen brushes reused across all 1.5s LIVE refresh ticks (zero per-frame brush allocations)
        private static readonly SolidColorBrush BrushStageCanvasBg = WidgetTheme.FreezeBrush(Color.FromRgb(8, 15, 26));
        private static readonly SolidColorBrush BrushMapIdleCountryFill = WidgetTheme.FreezeBrush(Color.FromRgb(20, 34, 52));
        private static readonly SolidColorBrush BrushMapIdleCountryStroke = WidgetTheme.FreezeBrush(Color.FromRgb(44, 70, 100));
        private static readonly SolidColorBrush BrushMapAllowFill = WidgetTheme.FreezeBrush(Color.FromArgb(150, 16, 185, 129));
        private static readonly SolidColorBrush BrushMapLoggedFill = WidgetTheme.FreezeBrush(Color.FromArgb(165, 245, 158, 11));
        private static readonly SolidColorBrush BrushMapBlockedFill = WidgetTheme.FreezeBrush(Color.FromArgb(180, 244, 63, 94));
        private static readonly SolidColorBrush BrushMapLegendBg = WidgetTheme.FreezeBrush(Color.FromArgb(215, 9, 15, 24));

        private static readonly SolidColorBrush BrushFlowHostBg = WidgetTheme.FreezeBrush(Color.FromRgb(28, 21, 14));
        private static readonly SolidColorBrush BrushFlowProcBg = WidgetTheme.FreezeBrush(Color.FromRgb(13, 24, 38));
        private static readonly SolidColorBrush BrushFlowAllowBg = WidgetTheme.FreezeBrush(Color.FromRgb(12, 29, 25));
        private static readonly SolidColorBrush BrushFlowWarnBg = WidgetTheme.FreezeBrush(Color.FromRgb(33, 25, 11));
        private static readonly SolidColorBrush BrushFlowBlockBg = WidgetTheme.FreezeBrush(Color.FromRgb(34, 12, 22));

        private static readonly SolidColorBrush BrushHeatCold = WidgetTheme.FreezeBrush(Color.FromRgb(14, 23, 36));
        private static readonly SolidColorBrush BrushHeatLow = WidgetTheme.FreezeBrush(Color.FromArgb(150, 14, 116, 144));
        private static readonly SolidColorBrush BrushHeatMid = WidgetTheme.FreezeBrush(Color.FromArgb(170, 16, 185, 129));
        private static readonly SolidColorBrush BrushHeatWarm = WidgetTheme.FreezeBrush(Color.FromArgb(195, 245, 158, 11));
        private static readonly SolidColorBrush BrushHeatHot = WidgetTheme.FreezeBrush(Color.FromArgb(205, 244, 63, 94));
        private static readonly SolidColorBrush BrushDragPreviewBorder = WidgetTheme.FreezeBrush(Color.FromRgb(56, 189, 248));

        private sealed class PanelDefinition
        {
            public string Id;
            public string Title;
            public string Subtitle;
            public int RequiredTierLevel;
            public Brush AccentBrush;
            public Action OnDrillDown;
        }

        private sealed class PanelRuntimeSlot
        {
            public PanelDefinition Def;
            public Border OuterCard;
            public Grid BodyHost;
            public Rect Bounds;
            public double NormX;
            public double NormY;
            public double NormW;
            public double NormH;
            public bool IsVisible;
            public bool RenderQueued;
        }

        private sealed class ConnectionHeatEntry
        {
            public string ProcessOrService;
            public string EndpointLabel;
            public string CountryCode;
            public string ProtocolService;
            public long TotalBytes;
            public long BytesSent;
            public long BytesReceived;
            public int FlowCount;
            public bool IsBlocked;
            public bool IsNonFvey;
        }

        private sealed class CachedCountryGeo
        {
            public string Iso2;
            public StreamGeometry Geometry;
        }

        private readonly Window _ownerWindow;
        private readonly string _baseDir;
        private readonly Func<int> _getActiveTierLevel;
        private readonly Action<string> _navigateTarget;
        private readonly Action<DateTime, DateTime, string> _requestTimeframeTelemetry;
        private readonly Action _openDomainInfraLookup;
        private readonly Action<string> _setFooterNotice;

        private readonly WorldCountryAtlas _worldAtlas;

        private readonly List<PanelDefinition> _panelDefs = new List<PanelDefinition>();
        private readonly Dictionary<string, PanelRuntimeSlot> _slots = new Dictionary<string, PanelRuntimeSlot>(StringComparer.OrdinalIgnoreCase);

        // Cached projected World Map geometries (re-projected ONLY when World Map panel pixel size changes)
        private int _cachedWorldPixelW = -1;
        private int _cachedWorldPixelH = -1;
        private List<CachedCountryGeo> _cachedWorldCountries;

        // Top Toolbar Controls
        private Border _toolbarBorder;
        private ComboBox _timeframeCombo;
        private Border _livePulseBadge;
        private StackPanel _customDateHost;
        private Button _fromDateBtn;
        private Button _toDateBtn;
        private TextBlock _customSpanBadge;
        private Popup _calendarPopup;
        private System.Windows.Controls.Calendar _popupCalendar;
        private bool _editingFromDate;
        private DateTime _customFromUtcDate;
        private DateTime _customToUtcDate;
        private string _activePreset = "live";
        private bool _suppressTimeframeEvents;

        private Button _panelsDropdownBtn;
        private Popup _panelsDropdownPopup;
        private StackPanel _panelsChecklistStack;
        private Button _btnQuickForensics;
        private Button _btnQuickBaseline;
        private Button _btnQuickSandbox;
        private Button _resetBtn;

        // Magnetic Snap Workspace Canvas
        private ScrollViewer _canvasScroll;
        private Grid _stageHost;
        private Canvas _panelCanvas;
        private Line _snapGuideV;
        private Line _snapGuideH;
        private bool _hasCustomLayoutLoaded;
        private bool _isInteractiveDragOrResizeActive;
        private double _lastViewportW;
        private double _lastViewportH;

        // Latest Real Telemetry Cache
        private TelemetrySnapshot _latestSnapshot;
        private ForensicTransferQueryReport _latestTransfers;
        private ForensicHeatmapReport _latestHeatmap;
        private ThreatVaultOverviewReport _latestThreatVault;

        // Persistent 60-FPS 3D Rotatable World Globe on Main Dashboard
        private InteractiveWorldGlobeControl _dashboardWorldGlobe;
        private bool _isWorldGlobeFullPage;
        private int _lastWorldGlobeFullPageToggleTick;
        private bool _hasWorldGlobeFullPageToggleTick;

        public InteractiveWorldGlobeControl WorldGlobeForVerify
        {
            get { return _dashboardWorldGlobe; }
        }

        public Grid GetPanelBodyHostForVerify(string panelId)
        {
            PanelRuntimeSlot slot;
            if (!string.IsNullOrEmpty(panelId) && _slots.TryGetValue(panelId, out slot) && slot != null)
            {
                return slot.BodyHost;
            }
            return null;
        }

        private bool IsWithinFullPageGlobeExitCooldown()
        {
            if (!_hasWorldGlobeFullPageToggleTick) return false;
            int elapsed = unchecked(Environment.TickCount - _lastWorldGlobeFullPageToggleTick);
            return elapsed >= 0 && elapsed < 360;
        }

        public bool IsWorldGlobeFullPage
        {
            get { return _isWorldGlobeFullPage; }
        }

        public string ActiveTimeframePreset
        {
            get { return _activePreset; }
        }

        public Button ResetDashboardButton
        {
            get { return _resetBtn; }
        }

        public int VisiblePanelCount
        {
            get
            {
                int c = 0;
                foreach (KeyValuePair<string, PanelRuntimeSlot> kv in _slots)
                {
                    if (kv.Value != null && kv.Value.IsVisible && kv.Value.OuterCard.Visibility == Visibility.Visible)
                        c++;
                }
                return c;
            }
        }

        public ExecutiveDashboardWorkspaceControl(
            Window ownerWindow,
            string baseDir,
            Func<int> getActiveTierLevel,
            Action<string> navigateTarget,
            Action<DateTime, DateTime, string> requestTimeframeTelemetry,
            Action openDomainInfraLookup,
            Action<string> setFooterNotice)
        {
            _ownerWindow = ownerWindow;
            _baseDir = string.IsNullOrEmpty(baseDir) ? AppDomain.CurrentDomain.BaseDirectory : baseDir;
            _getActiveTierLevel = getActiveTierLevel ?? delegate { return 4; };
            _navigateTarget = navigateTarget ?? delegate { };
            _requestTimeframeTelemetry = requestTimeframeTelemetry;
            _openDomainInfraLookup = openDomainInfraLookup;
            _setFooterNotice = setFooterNotice;

            _worldAtlas = WorldCountryAtlas.LoadDefault(_baseDir);

            DateTime todayUtc = DateTime.UtcNow.Date;
            _customToUtcDate = todayUtc;
            _customFromUtcDate = todayUtc.AddDays(-6);

            LoadPersistedTimeframePreference();

            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            RegisterPanelDefinitions();
            BuildTopToolbar();
            BuildMagneticWorkspaceStage();
            BuildCalendarPopup();
            BuildPanelsCustomizationPopup();

            LoadOrArrangePanels(true);

            Loaded += delegate
            {
                OnDashboardViewportResized(true);
            };

            _canvasScroll.SizeChanged += delegate
            {
                OnDashboardViewportResized(false);
            };
        }

        public void GetPanelBoundsForTest(string panelId, out Rect bounds)
        {
            PanelRuntimeSlot slot;
            if (!string.IsNullOrEmpty(panelId) && _slots.TryGetValue(panelId, out slot) && slot != null)
            {
                bounds = slot.Bounds;
                return;
            }
            bounds = Rect.Empty;
        }

        public void ResizeViewportForTest(double stageWidth, double stageHeight)
        {
            if (stageWidth < 520.0 || stageHeight < 300.0) return;
            _lastViewportW = stageWidth;
            _lastViewportH = stageHeight;
            if (_hasCustomLayoutLoaded)
            {
                ProjectCustomPanelsToViewport(stageWidth, stageHeight);
            }
            else
            {
                ArrangeDefaultResponsiveGrid(stageWidth, stageHeight);
            }
            UpdateCanvasScrollExtent(stageWidth, stageHeight);
            RenderAllVisiblePanels();
        }

        public void SetCustomPanelBoundsForTest(string panelId, Rect newBounds, double refStageW, double refStageH)
        {
            PanelRuntimeSlot slot;
            if (string.IsNullOrEmpty(panelId) || !_slots.TryGetValue(panelId, out slot) || slot == null) return;
            slot.Bounds = newBounds;
            ApplySlotBounds(slot);
            _hasCustomLayoutLoaded = true;
            CaptureAllNormalizedRatios(Math.Max(520.0, refStageW), Math.Max(300.0, refStageH));
        }

        private void GetEffectiveStageViewport(out double stageW, out double stageH)
        {
            double sw = (_canvasScroll != null && _canvasScroll.ActualWidth > 320.0)
                ? _canvasScroll.ActualWidth
                : (ActualWidth > 320.0 ? ActualWidth : (_lastViewportW > 320.0 ? _lastViewportW : 1380.0));
            double sh = (_canvasScroll != null && _canvasScroll.ActualHeight > 220.0)
                ? _canvasScroll.ActualHeight
                : (ActualHeight > 260.0 ? (ActualHeight - 46.0) : (_lastViewportH > 220.0 ? _lastViewportH : 620.0));

            stageW = Math.Max(560.0, Math.Floor(sw - 2.0));
            stageH = Math.Max(340.0, Math.Floor(sh - 2.0));
        }

        private void OnDashboardViewportResized(bool force)
        {
            if (_isInteractiveDragOrResizeActive) return;
            if (!IsVisible && !force) return;
            if (_canvasScroll == null || _canvasScroll.ActualWidth < 480.0 || _canvasScroll.ActualHeight < 260.0)
            {
                return;
            }

            double stageW;
            double stageH;
            GetEffectiveStageViewport(out stageW, out stageH);

            if (!force &&
                Math.Abs(stageW - _lastViewportW) < 2.0 &&
                Math.Abs(stageH - _lastViewportH) < 2.0)
            {
                return;
            }

            _lastViewportW = stageW;
            _lastViewportH = stageH;

            if (_hasCustomLayoutLoaded)
            {
                ProjectCustomPanelsToViewport(stageW, stageH);
            }
            else
            {
                ArrangeDefaultResponsiveGrid(stageW, stageH);
            }

            UpdateCanvasScrollExtent(stageW, stageH);
            ApplyFullPageGlobeOverrideIfActive(stageW, stageH);
            RenderAllVisiblePanels();
        }

        private void LoadPersistedTimeframePreference()
        {
            UserDisplaySettings cur = UserDisplaySettings.Current;
            string tf = (cur.DashboardTimeframePreset ?? "live").Trim().ToLowerInvariant();
            if (tf == "live" || tf == "12h" || tf == "24h" || tf == "48h" || tf == "72h" || tf == "7d" || tf == "30d" || tf == "custom")
            {
                _activePreset = tf;
            }
            else
            {
                _activePreset = "live";
            }

            DateTime parsedFrom;
            if (!string.IsNullOrEmpty(cur.DashboardCustomFromDateIso) &&
                DateTime.TryParseExact(cur.DashboardCustomFromDateIso, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out parsedFrom))
            {
                _customFromUtcDate = parsedFrom.Date;
            }
            DateTime parsedTo;
            if (!string.IsNullOrEmpty(cur.DashboardCustomToDateIso) &&
                DateTime.TryParseExact(cur.DashboardCustomToDateIso, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out parsedTo))
            {
                _customToUtcDate = parsedTo.Date;
            }
            NormalizeCustomDateOrder();
        }

        private void NormalizeCustomDateOrder()
        {
            if (_customFromUtcDate > _customToUtcDate)
            {
                DateTime tmp = _customFromUtcDate;
                _customFromUtcDate = _customToUtcDate;
                _customToUtcDate = tmp;
            }
            if ((_customToUtcDate - _customFromUtcDate).TotalDays > 366)
            {
                _customFromUtcDate = _customToUtcDate.AddDays(-366);
            }
        }

        public void GetActiveTimeWindowUtc(out DateTime startUtc, out DateTime endUtc, out string windowLabel)
        {
            DateTime nowUtc = DateTime.UtcNow;
            endUtc = nowUtc;
            if (_activePreset == "live")
            {
                startUtc = nowUtc.AddMinutes(-15);
                windowLabel = "LIVE (Active Now)";
            }
            else if (_activePreset == "12h")
            {
                startUtc = nowUtc.AddHours(-12);
                windowLabel = "Last 12 Hours";
            }
            else if (_activePreset == "24h")
            {
                startUtc = nowUtc.AddHours(-24);
                windowLabel = "Last 24 Hours";
            }
            else if (_activePreset == "48h")
            {
                startUtc = nowUtc.AddHours(-48);
                windowLabel = "Last 48 Hours";
            }
            else if (_activePreset == "72h")
            {
                startUtc = nowUtc.AddHours(-72);
                windowLabel = "Last 72 Hours";
            }
            else if (_activePreset == "7d")
            {
                startUtc = nowUtc.AddDays(-7);
                windowLabel = "Last 1 Week (7d)";
            }
            else if (_activePreset == "30d")
            {
                startUtc = nowUtc.AddDays(-30);
                windowLabel = "Last 1 Month (30d)";
            }
            else if (_activePreset == "custom")
            {
                NormalizeCustomDateOrder();
                startUtc = DateTime.SpecifyKind(_customFromUtcDate.Date, DateTimeKind.Utc);
                endUtc = DateTime.SpecifyKind(_customToUtcDate.Date.AddDays(1).AddMilliseconds(-1), DateTimeKind.Utc);
                int days = Math.Max(1, (int)Math.Round((_customToUtcDate.Date - _customFromUtcDate.Date).TotalDays) + 1);
                windowLabel = string.Format(
                    CultureInfo.InvariantCulture,
                    "{0} Day{1} ({2:yyyy-MM-dd} → {3:yyyy-MM-dd})",
                    days,
                    days == 1 ? "" : "s",
                    _customFromUtcDate,
                    _customToUtcDate);
            }
            else
            {
                startUtc = nowUtc.AddMinutes(-15);
                windowLabel = "LIVE (Active Now)";
            }
        }

        private void RegisterPanelDefinitions()
        {
            _panelDefs.Clear();
            _panelDefs.Add(new PanelDefinition
            {
                Id = PanelKpiPulse,
                Title = "TIMEFRAME THREAT & TRAFFIC PULSE",
                Subtitle = "Click any KPI card to jump to Live, Blocked, Logging, or Data Tracker",
                RequiredTierLevel = 1,
                AccentBrush = WidgetTheme.BrushEmerald,
                OnDrillDown = delegate { _navigateTarget("live"); }
            });
            _panelDefs.Add(new PanelDefinition
            {
                Id = PanelWorldMap,
                Title = "GLOBAL CONNECTIONS, BLOCKS & LOGS MAP",
                Subtitle = "Drag to rotate 3D Globe · Click Country for Flag · Click Connection for Forensics · Double-Click Full Page · Right-Click Go to Heatmap",
                RequiredTierLevel = 1,
                AccentBrush = WidgetTheme.BrushCyan,
                OnDrillDown = delegate { _navigateTarget(_getActiveTierLevel() >= 2 ? "worldmap" : "live"); }
            });
            _panelDefs.Add(new PanelDefinition
            {
                Id = PanelProcessFlow,
                Title = "PROCESS & SERVICE FLOW MAP",
                Subtitle = "Click to open full Interactive Process & Service Traffic Forensics Map",
                RequiredTierLevel = 2,
                AccentBrush = WidgetTheme.BrushCrimsonBright,
                OnDrillDown = delegate { _navigateTarget("forensics_network"); }
            });
            _panelDefs.Add(new PanelDefinition
            {
                Id = PanelDataHeatmap,
                Title = "CONNECTION & DATA USAGE HEATMAP",
                Subtitle = "LIVE per-connection thermal map or timeframe data heatmap — click for Data Tracker & Calendar Heatmap",
                RequiredTierLevel = 1,
                AccentBrush = WidgetTheme.BrushAmberBright,
                OnDrillDown = delegate { _navigateTarget(_getActiveTierLevel() >= 2 ? "heatmap_calendar" : "logging"); }
            });
            _panelDefs.Add(new PanelDefinition
            {
                Id = PanelThreatLedger,
                Title = "TOP BLOCKED THREATS & SECURITY ALERTS",
                Subtitle = "Click to open full Blocked Firewall Events & Containment Table",
                RequiredTierLevel = 1,
                AccentBrush = WidgetTheme.BrushCrimson,
                OnDrillDown = delegate { _navigateTarget("blocked"); }
            });
            _panelDefs.Add(new PanelDefinition
            {
                Id = PanelDomainInfra,
                Title = "3-LAYER DOMAIN, DNS & CDN WATCH",
                Subtitle = "Click to inspect WHOIS Registration, Authoritative NS & CDN Masking",
                RequiredTierLevel = 1,
                AccentBrush = WidgetTheme.BrushCyan,
                OnDrillDown = delegate { _navigateTarget("logging"); }
            });
            _panelDefs.Add(new PanelDefinition
            {
                Id = PanelSandboxPulse,
                Title = "HONEYPOT SANDBOX & TRIPWIRE PULSE",
                Subtitle = "Click to watch live Simulated Honeypot Sandbox & Decoy Traps",
                RequiredTierLevel = 3,
                AccentBrush = WidgetTheme.BrushRoyalPurpleOutline,
                OnDrillDown = delegate { _navigateTarget("sandbox"); }
            });
        }

        private void BuildTopToolbar()
        {
            _toolbarBorder = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 5, 10, 5),
                Margin = new Thickness(0, 0, 0, 6)
            };

            Grid bar = new Grid();
            bar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            bar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            bar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            // Left: Timeframe Dropdown (LIVE default on top, then 24h, 48h, 72h, 1w, 1m, Custom Date Range) + Popup Calendars
            StackPanel leftRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            TextBlock tfLbl = WidgetTheme.MakeSingleLineText("Timeframe:", 11.4, FontWeights.Bold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi);
            tfLbl.Margin = new Thickness(0, 0, 7, 0);
            leftRow.Children.Add(tfLbl);

            _timeframeCombo = WidgetTheme.MakeDarkComboBox(false, "Select LIVE real-time view or historical timeframe for all Dashboard displays");
            _timeframeCombo.Width = 182;
            _timeframeCombo.MinHeight = 26;
            _timeframeCombo.Items.Add("● LIVE (Default)");
            _timeframeCombo.Items.Add("12 Hours");
            _timeframeCombo.Items.Add("24 Hours");
            _timeframeCombo.Items.Add("48 Hours");
            _timeframeCombo.Items.Add("72 Hours");
            _timeframeCombo.Items.Add("1 Week (7 Days)");
            _timeframeCombo.Items.Add("1 Month (30 Days)");
            _timeframeCombo.Items.Add("Custom Date Range...");
            SyncTimeframeComboIndexFromPreset();
            _timeframeCombo.SelectionChanged += OnTimeframeComboChanged;
            leftRow.Children.Add(_timeframeCombo);

            _livePulseBadge = new Border
            {
                Background = WidgetTheme.BrushEmeraldDim,
                BorderBrush = WidgetTheme.BrushEmerald,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(7, 2, 7, 2),
                Margin = new Thickness(8, 0, 0, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Visibility = _activePreset == "live" ? Visibility.Visible : Visibility.Collapsed,
                Child = WidgetTheme.MakeSingleLineText("● REAL-TIME STREAM", 9.8, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono)
            };
            leftRow.Children.Add(_livePulseBadge);

            _customDateHost = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(10, 0, 0, 0),
                Visibility = _activePreset == "custom" ? Visibility.Visible : Visibility.Collapsed
            };

            TextBlock fromLbl = WidgetTheme.MakeSingleLineText("From:", 10.8, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            fromLbl.Margin = new Thickness(0, 0, 4, 0);
            _customDateHost.Children.Add(fromLbl);

            _fromDateBtn = WidgetTheme.MakeTacticalButton(
                "📅 " + _customFromUtcDate.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + " ▾",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushInputBg,
                WidgetTheme.BrushCyan,
                new Thickness(8, 3, 8, 3));
            _fromDateBtn.MinHeight = 25;
            _fromDateBtn.Margin = new Thickness(0, 0, 8, 0);
            _fromDateBtn.ToolTip = "Click to open popup calendar and select FROM date";
            _fromDateBtn.Click += delegate { OpenCalendarPopup(true); };
            _customDateHost.Children.Add(_fromDateBtn);

            TextBlock toLbl = WidgetTheme.MakeSingleLineText("To:", 10.8, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            toLbl.Margin = new Thickness(0, 0, 4, 0);
            _customDateHost.Children.Add(toLbl);

            _toDateBtn = WidgetTheme.MakeTacticalButton(
                "📅 " + _customToUtcDate.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + " ▾",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushInputBg,
                WidgetTheme.BrushCyan,
                new Thickness(8, 3, 8, 3));
            _toDateBtn.MinHeight = 25;
            _toDateBtn.Margin = new Thickness(0, 0, 8, 0);
            _toDateBtn.ToolTip = "Click to open popup calendar and select TO date";
            _toDateBtn.Click += delegate { OpenCalendarPopup(false); };
            _customDateHost.Children.Add(_toDateBtn);

            _customSpanBadge = WidgetTheme.MakeSingleLineText("", 10.5, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            Border spanPill = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(7, 2, 7, 2),
                VerticalAlignment = VerticalAlignment.Center,
                Child = _customSpanBadge
            };
            _customDateHost.Children.Add(spanPill);
            UpdateCustomDateButtonLabels();

            leftRow.Children.Add(_customDateHost);
            SetColumn(leftRow, 0);
            bar.Children.Add(leftRow);

            // Center: Analyst & Forensic Quick-Action Strip
            StackPanel analystBar = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(10, 0, 10, 0)
            };

            _btnQuickForensics = WidgetTheme.MakeTacticalButton(
                "🔍 Process Forensics",
                WidgetTheme.BrushCrimsonBright,
                WidgetTheme.BrushCrimsonDim,
                WidgetTheme.BrushCrimsonBright,
                new Thickness(9, 3, 9, 3));
            _btnQuickForensics.MinHeight = 25;
            _btnQuickForensics.Margin = new Thickness(0, 0, 6, 0);
            _btnQuickForensics.ToolTip = "Jump directly to Network Process & Service Traffic Forensics Map";
            _btnQuickForensics.Click += delegate { _navigateTarget("forensics_network"); };
            analystBar.Children.Add(_btnQuickForensics);

            Button btnWhois = WidgetTheme.MakeTacticalButton(
                "🌐 3-Layer WHOIS / DNS",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(9, 3, 9, 3));
            btnWhois.MinHeight = 25;
            btnWhois.Margin = new Thickness(0, 0, 6, 0);
            btnWhois.ToolTip = "Inspect Domain Registration (RDAP/WHOIS), Authoritative NS & Hosting/CDN Masking";
            btnWhois.Click += delegate
            {
                if (_openDomainInfraLookup != null) _openDomainInfraLookup();
                else _navigateTarget("logging");
            };
            analystBar.Children.Add(btnWhois);

            _btnQuickBaseline = WidgetTheme.MakeTacticalButton(
                "🛡 Boot & Baseline",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(9, 3, 9, 3));
            _btnQuickBaseline.MinHeight = 25;
            _btnQuickBaseline.Margin = new Thickness(0, 0, 6, 0);
            _btnQuickBaseline.ToolTip = "Open CNSA 2.0 Sealed System, Driver & UEFI Bootsector Baseline";
            _btnQuickBaseline.Click += delegate { _navigateTarget("threat_vault_baseline"); };
            analystBar.Children.Add(_btnQuickBaseline);

            _btnQuickSandbox = WidgetTheme.MakeTacticalButton(
                "🖥 Honeypot Sandbox",
                WidgetTheme.BrushRoyalPurpleOutline,
                WidgetTheme.BrushRoyalPurpleDim,
                WidgetTheme.BrushRoyalPurpleOutline,
                new Thickness(9, 3, 9, 3));
            _btnQuickSandbox.MinHeight = 25;
            _btnQuickSandbox.ToolTip = "Watch live Simulated Honeypot Virtual Environment & Decoy Port Traps";
            _btnQuickSandbox.Click += delegate { _navigateTarget("sandbox"); };
            analystBar.Children.Add(_btnQuickSandbox);

            SetColumn(analystBar, 1);
            bar.Children.Add(analystBar);

            // Right: Customize Panels Dropdown + Screenshot + "↻ Reset" Button
            StackPanel rightRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            _panelsDropdownBtn = WidgetTheme.MakeTacticalButton(
                "⊞ Panels ▾",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushAmberBright,
                new Thickness(9, 3, 9, 3));
            _panelsDropdownBtn.MinHeight = 25;
            _panelsDropdownBtn.Margin = new Thickness(0, 0, 6, 0);
            _panelsDropdownBtn.ToolTip = "Add or remove Dashboard panels (drag headers to magnetically snap · drag edges/corners to expand)";
            _panelsDropdownBtn.Click += delegate { TogglePanelsCustomizationDropdown(); };
            rightRow.Children.Add(_panelsDropdownBtn);

            Button shotBtn = WidgetTheme.MakeForensicScreenshotButton(
                delegate { return this; },
                delegate { return Window.GetWindow(this) ?? _ownerWindow; },
                delegate { return "ExecutiveDashboard_" + _activePreset; },
                _setFooterNotice,
                new Thickness(8, 3, 8, 3));
            shotBtn.MinHeight = 25;
            shotBtn.Margin = new Thickness(0, 0, 6, 0);
            rightRow.Children.Add(shotBtn);

            _resetBtn = WidgetTheme.MakeTacticalButton(
                "↻ Reset",
                WidgetTheme.BrushSoftWhite,
                WidgetTheme.BrushCardAltBg,
                WidgetTheme.BrushBorderBright,
                new Thickness(10, 3, 10, 3));
            _resetBtn.MinHeight = 25;
            _resetBtn.ToolTip = "Reset Dashboard to LIVE mode and full-window responsive magnetic layout";
            _resetBtn.Click += delegate { ResetDashboardToDefaults(); };
            rightRow.Children.Add(_resetBtn);

            SetColumn(rightRow, 2);
            bar.Children.Add(rightRow);

            _toolbarBorder.Child = bar;
            SetRow(_toolbarBorder, 0);
            Children.Add(_toolbarBorder);
        }

        private void BuildMagneticWorkspaceStage()
        {
            _canvasScroll = new ScrollViewer
            {
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                Background = Brushes.Transparent,
                Padding = new Thickness(0)
            };

            _stageHost = new Grid { Background = Brushes.Transparent };
            _panelCanvas = new Canvas
            {
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Top,
                ClipToBounds = false
            };

            _snapGuideV = new Line
            {
                Stroke = WidgetTheme.BrushCyan,
                StrokeThickness = 1.7,
                StrokeDashArray = new DoubleCollection(new double[] { 4.0, 3.0 }),
                Visibility = Visibility.Collapsed,
                IsHitTestVisible = false
            };
            _snapGuideH = new Line
            {
                Stroke = WidgetTheme.BrushCyan,
                StrokeThickness = 1.7,
                StrokeDashArray = new DoubleCollection(new double[] { 4.0, 3.0 }),
                Visibility = Visibility.Collapsed,
                IsHitTestVisible = false
            };
            Panel.SetZIndex(_snapGuideV, 950);
            Panel.SetZIndex(_snapGuideH, 950);
            _panelCanvas.Children.Add(_snapGuideV);
            _panelCanvas.Children.Add(_snapGuideH);

            for (int i = 0; i < _panelDefs.Count; i++)
            {
                PanelDefinition def = _panelDefs[i];
                PanelRuntimeSlot slot = CreateInteractivePanelCard(def);
                _slots[def.Id] = slot;
                _panelCanvas.Children.Add(slot.OuterCard);
            }

            _stageHost.Children.Add(_panelCanvas);
            _canvasScroll.Content = _stageHost;
            SetRow(_canvasScroll, 1);
            Children.Add(_canvasScroll);
        }

        private void BuildCalendarPopup()
        {
            _popupCalendar = new System.Windows.Controls.Calendar
            {
                SelectionMode = CalendarSelectionMode.SingleDate,
                Background = WidgetTheme.BrushCardBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(1)
            };
            _popupCalendar.SelectedDatesChanged += delegate
            {
                if (!_popupCalendar.SelectedDate.HasValue) return;
                DateTime picked = _popupCalendar.SelectedDate.Value.Date;
                if (_editingFromDate)
                {
                    _customFromUtcDate = picked;
                }
                else
                {
                    _customToUtcDate = picked;
                }
                NormalizeCustomDateOrder();
                UpdateCustomDateButtonLabels();
                _calendarPopup.IsOpen = false;
                Mouse.Capture(null);
                PersistTimeframeAndTriggerRefresh();
            };

            Border wrap = new Border
            {
                Background = WidgetTheme.BrushWindowBg,
                BorderBrush = WidgetTheme.BrushRoyalPurpleOutline,
                BorderThickness = new Thickness(2),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(8),
                Child = _popupCalendar
            };

            _calendarPopup = new Popup
            {
                StaysOpen = false,
                AllowsTransparency = true,
                Placement = PlacementMode.Bottom,
                VerticalOffset = 4,
                Child = wrap
            };
        }

        private void OpenCalendarPopup(bool isFromDate)
        {
            _editingFromDate = isFromDate;
            _popupCalendar.SelectedDate = isFromDate ? _customFromUtcDate : _customToUtcDate;
            _popupCalendar.DisplayDate = isFromDate ? _customFromUtcDate : _customToUtcDate;
            _calendarPopup.PlacementTarget = isFromDate ? _fromDateBtn : _toDateBtn;
            _calendarPopup.IsOpen = true;
        }

        private void BuildPanelsCustomizationPopup()
        {
            _panelsChecklistStack = new StackPanel
            {
                Orientation = Orientation.Vertical,
                MinWidth = 285
            };

            Border wrap = new Border
            {
                Background = WidgetTheme.BrushWindowBg,
                BorderBrush = WidgetTheme.BrushRoyalPurpleOutline,
                BorderThickness = new Thickness(2),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(12, 10, 12, 10),
                Child = _panelsChecklistStack
            };

            _panelsDropdownPopup = new Popup
            {
                StaysOpen = false,
                AllowsTransparency = true,
                Placement = PlacementMode.Bottom,
                VerticalOffset = 4,
                Child = wrap
            };
        }

        private void TogglePanelsCustomizationDropdown()
        {
            if (_panelsDropdownPopup.IsOpen)
            {
                _panelsDropdownPopup.IsOpen = false;
                return;
            }
            RebuildPanelsChecklistItems();
            _panelsDropdownPopup.PlacementTarget = _panelsDropdownBtn;
            _panelsDropdownPopup.IsOpen = true;
        }

        private void RebuildPanelsChecklistItems()
        {
            _panelsChecklistStack.Children.Clear();
            int tier = _getActiveTierLevel();

            TextBlock hdr = WidgetTheme.MakeSingleLineText(
                "CUSTOMIZE DASHBOARD PANELS",
                11.2,
                FontWeights.Bold,
                WidgetTheme.BrushAmberBright,
                WidgetTheme.FontMono);
            hdr.Margin = new Thickness(0, 0, 0, 6);
            _panelsChecklistStack.Children.Add(hdr);

            for (int i = 0; i < _panelDefs.Count; i++)
            {
                PanelDefinition def = _panelDefs[i];
                if (tier < def.RequiredTierLevel) continue;

                PanelRuntimeSlot slot = _slots[def.Id];
                CheckBox cb = WidgetTheme.MakeColoredCheckBox(
                    def.Title,
                    def.AccentBrush,
                    WidgetTheme.BrushCardAltBg,
                    WidgetTheme.BrushTextPrimary);
                cb.IsChecked = slot.IsVisible;
                cb.Margin = new Thickness(0, 3, 0, 3);
                string capturedId = def.Id;
                cb.Click += delegate
                {
                    SetPanelVisibility(capturedId, cb.IsChecked == true, true);
                };
                _panelsChecklistStack.Children.Add(cb);
            }
        }

        public void SetPanelVisibility(string panelId, bool visible, bool persist)
        {
            PanelRuntimeSlot slot;
            if (string.IsNullOrEmpty(panelId) || !_slots.TryGetValue(panelId, out slot)) return;

            int tier = _getActiveTierLevel();
            bool allowed = tier >= slot.Def.RequiredTierLevel;
            slot.IsVisible = visible;
            slot.OuterCard.Visibility = (visible && allowed) ? Visibility.Visible : Visibility.Collapsed;

            double stageW;
            double stageH;
            GetEffectiveStageViewport(out stageW, out stageH);

            if (!_hasCustomLayoutLoaded)
            {
                // Reflow remaining visible panels automatically so they expand to fill 100% of the viewing area!
                ArrangeDefaultResponsiveGrid(stageW, stageH);
                if (persist)
                {
                    PersistPanelSlotsToSettings(false);
                }
            }
            else
            {
                if (visible && allowed && (slot.Bounds.Width < MinPanelWidthPx || slot.Bounds.Height < MinPanelHeightPx))
                {
                    slot.Bounds = new Rect(0, 0, Math.Min(540.0, stageW), Math.Min(260.0, stageH));
                    ApplySlotBounds(slot);
                }
                CaptureAllNormalizedRatios(stageW, stageH);
                if (persist)
                {
                    PersistPanelSlotsToSettings(true);
                }
            }

            UpdateCanvasScrollExtent(stageW, stageH);
            ApplyFullPageGlobeOverrideIfActive(stageW, stageH);
            RenderAllVisiblePanels();
        }

        public void SyncActiveTierGating()
        {
            int tier = _getActiveTierLevel();
            if (_btnQuickForensics != null) _btnQuickForensics.Visibility = tier >= 2 ? Visibility.Visible : Visibility.Collapsed;
            if (_btnQuickBaseline != null) _btnQuickBaseline.Visibility = tier >= 3 ? Visibility.Visible : Visibility.Collapsed;
            if (_btnQuickSandbox != null) _btnQuickSandbox.Visibility = tier >= 3 ? Visibility.Visible : Visibility.Collapsed;

            foreach (KeyValuePair<string, PanelRuntimeSlot> kv in _slots)
            {
                PanelRuntimeSlot slot = kv.Value;
                bool allowed = tier >= slot.Def.RequiredTierLevel;
                slot.OuterCard.Visibility = (slot.IsVisible && allowed) ? Visibility.Visible : Visibility.Collapsed;
            }

            double stageW;
            double stageH;
            GetEffectiveStageViewport(out stageW, out stageH);

            if (!_hasCustomLayoutLoaded)
            {
                ArrangeDefaultResponsiveGrid(stageW, stageH);
            }
            else
            {
                ProjectCustomPanelsToViewport(stageW, stageH);
            }
            UpdateCanvasScrollExtent(stageW, stageH);
            ApplyFullPageGlobeOverrideIfActive(stageW, stageH);
            RenderAllVisiblePanels();
        }

        private void SyncTimeframeComboIndexFromPreset()
        {
            if (_timeframeCombo == null) return;
            _suppressTimeframeEvents = true;
            try
            {
                if (_activePreset == "live") _timeframeCombo.SelectedIndex = 0;
                else if (_activePreset == "12h") _timeframeCombo.SelectedIndex = 1;
                else if (_activePreset == "24h") _timeframeCombo.SelectedIndex = 2;
                else if (_activePreset == "48h") _timeframeCombo.SelectedIndex = 3;
                else if (_activePreset == "72h") _timeframeCombo.SelectedIndex = 4;
                else if (_activePreset == "7d") _timeframeCombo.SelectedIndex = 5;
                else if (_activePreset == "30d") _timeframeCombo.SelectedIndex = 6;
                else if (_activePreset == "custom") _timeframeCombo.SelectedIndex = 7;
                else _timeframeCombo.SelectedIndex = 0;
            }
            finally
            {
                _suppressTimeframeEvents = false;
            }
        }

        private void SyncTimeframeBadgesVisibility()
        {
            if (_livePulseBadge != null)
            {
                _livePulseBadge.Visibility = _activePreset == "live" ? Visibility.Visible : Visibility.Collapsed;
            }
            if (_customDateHost != null)
            {
                _customDateHost.Visibility = _activePreset == "custom" ? Visibility.Visible : Visibility.Collapsed;
            }
        }

        private void OnTimeframeComboChanged(object sender, SelectionChangedEventArgs e)
        {
            if (_suppressTimeframeEvents || _timeframeCombo == null) return;
            int idx = _timeframeCombo.SelectedIndex;
            if (idx == 0) _activePreset = "live";
            else if (idx == 1) _activePreset = "12h";
            else if (idx == 2) _activePreset = "24h";
            else if (idx == 3) _activePreset = "48h";
            else if (idx == 4) _activePreset = "72h";
            else if (idx == 5) _activePreset = "7d";
            else if (idx == 6) _activePreset = "30d";
            else if (idx == 7) _activePreset = "custom";
            else _activePreset = "live";

            SyncTimeframeBadgesVisibility();
            UpdateCustomDateButtonLabels();
            PersistTimeframeAndTriggerRefresh();
        }

        private void UpdateCustomDateButtonLabels()
        {
            if (_fromDateBtn != null)
            {
                _fromDateBtn.Content = "📅 " + _customFromUtcDate.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + " ▾";
            }
            if (_toDateBtn != null)
            {
                _toDateBtn.Content = "📅 " + _customToUtcDate.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + " ▾";
            }
            if (_customSpanBadge != null)
            {
                int days = Math.Max(1, (int)Math.Round((_customToUtcDate.Date - _customFromUtcDate.Date).TotalDays) + 1);
                _customSpanBadge.Text = days.ToString(CultureInfo.InvariantCulture) + (days == 1 ? " Day" : " Days");
            }
        }

        private void PersistTimeframeAndTriggerRefresh()
        {
            string tf = _activePreset;
            string fromIso = _customFromUtcDate.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            string toIso = _customToUtcDate.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
            {
                s.DashboardSchemaVersion = UserDisplaySettings.CurrentDashboardSchemaVersion;
                s.DashboardTimeframePreset = tf;
                s.DashboardCustomFromDateIso = fromIso;
                s.DashboardCustomToDateIso = toIso;
            }, false);

            RequestTimeframeRefreshNow();
        }

        public void RequestTimeframeRefreshNow()
        {
            DateTime startUtc;
            DateTime endUtc;
            string label;
            GetActiveTimeWindowUtc(out startUtc, out endUtc, out label);
            if (_requestTimeframeTelemetry != null)
            {
                _requestTimeframeTelemetry(startUtc, endUtc, label);
            }
            RenderAllVisiblePanels();
        }

        public void SelectTimeframePresetForUi(string presetKey, DateTime? customFromUtc, DateTime? customToUtc, bool persist)
        {
            string tf = (presetKey ?? "live").Trim().ToLowerInvariant();
            if (tf != "live" && tf != "12h" && tf != "24h" && tf != "48h" && tf != "72h" && tf != "7d" && tf != "30d" && tf != "custom")
            {
                tf = "live";
            }
            _activePreset = tf;
            if (customFromUtc.HasValue) _customFromUtcDate = customFromUtc.Value.Date;
            if (customToUtc.HasValue) _customToUtcDate = customToUtc.Value.Date;
            NormalizeCustomDateOrder();

            SyncTimeframeComboIndexFromPreset();
            SyncTimeframeBadgesVisibility();
            UpdateCustomDateButtonLabels();

            if (persist)
            {
                PersistTimeframeAndTriggerRefresh();
            }
            else
            {
                RequestTimeframeRefreshNow();
            }
        }

        public void ResetDashboardToDefaults()
        {
            _isWorldGlobeFullPage = false;
            if (_dashboardWorldGlobe != null)
            {
                _dashboardWorldGlobe.IsFullPageExpanded = false;
                _dashboardWorldGlobe.ResetOrientation();
            }

            _activePreset = "live";
            DateTime todayUtc = DateTime.UtcNow.Date;
            _customToUtcDate = todayUtc;
            _customFromUtcDate = todayUtc.AddDays(-6);
            SyncTimeframeComboIndexFromPreset();
            SyncTimeframeBadgesVisibility();
            UpdateCustomDateButtonLabels();

            _hasCustomLayoutLoaded = false;
            foreach (KeyValuePair<string, PanelRuntimeSlot> kv in _slots)
            {
                kv.Value.IsVisible = true;
            }

            UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
            {
                s.DashboardSchemaVersion = UserDisplaySettings.CurrentDashboardSchemaVersion;
                s.DashboardTimeframePreset = "live";
                s.DashboardCustomFromDateIso = "";
                s.DashboardCustomToDateIso = "";
                if (s.DashboardPanels != null) s.DashboardPanels.Clear();
            }, false);

            double stageW;
            double stageH;
            GetEffectiveStageViewport(out stageW, out stageH);
            ArrangeDefaultResponsiveGrid(stageW, stageH);
            SyncActiveTierGating();
            RequestTimeframeRefreshNow();

            if (_setFooterNotice != null)
            {
                _setFooterNotice("Reset Dashboard to LIVE real-time view and full-window magnetic layout.");
            }
        }

        // ============================================================================================
        // SMOOTH 1:1 DRAG, MULTI-EDGE RESIZE & NEIGHBOR-AWARE MAGNETIC SNAP ENGINE
        // ============================================================================================
        private PanelRuntimeSlot CreateInteractivePanelCard(PanelDefinition def)
        {
            PanelRuntimeSlot slot = new PanelRuntimeSlot
            {
                Def = def,
                IsVisible = true,
                Bounds = new Rect(0, 0, 440, 230)
            };

            Border outer = new Border
            {
                Width = slot.Bounds.Width,
                Height = slot.Bounds.Height,
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1.3),
                CornerRadius = new CornerRadius(6),
                ClipToBounds = true
            };

            Grid shell = new Grid();
            shell.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            shell.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Border hdr = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = def.AccentBrush,
                BorderThickness = new Thickness(3.2, 0, 0, 1),
                Padding = new Thickness(8, 4, 6, 4),
                Cursor = Cursors.SizeAll,
                ToolTip = "Drag header to move & magnetically snap into adjacent panels or window borders · Drag any edge/corner to expand"
            };

            Grid hg = new Grid();
            hg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel titleStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            titleStack.Children.Add(WidgetTheme.MakeSingleLineText("⠿  " + def.Title, 11.0, FontWeights.Bold, def.AccentBrush, WidgetTheme.FontMono));
            SetColumn(titleStack, 0);
            hg.Children.Add(titleStack);

            Button openFullBtn = WidgetTheme.MakeTacticalButton(
                "Open ↗",
                def.AccentBrush,
                WidgetTheme.BrushInputBg,
                def.AccentBrush,
                new Thickness(7, 1.5, 7, 1.5));
            openFullBtn.MinHeight = 19;
            openFullBtn.FontSize = 10.0;
            openFullBtn.Margin = new Thickness(6, 0, 4, 0);
            openFullBtn.ToolTip = def.Subtitle;
            openFullBtn.Click += delegate
            {
                if (def.OnDrillDown != null) def.OnDrillDown();
            };
            SetColumn(openFullBtn, 1);
            hg.Children.Add(openFullBtn);

            Button hideBtn = WidgetTheme.MakeTacticalButton(
                "✕",
                WidgetTheme.BrushTextMuted,
                Brushes.Transparent,
                Brushes.Transparent,
                new Thickness(5, 1, 5, 1));
            hideBtn.MinHeight = 19;
            hideBtn.FontSize = 10.0;
            hideBtn.ToolTip = "Hide panel (re-enable anytime from '⊞ Panels ▾' or '↻ Reset')";
            string capturedId = def.Id;
            hideBtn.Click += delegate { SetPanelVisibility(capturedId, false, true); };
            SetColumn(hideBtn, 2);
            hg.Children.Add(hideBtn);

            hdr.Child = hg;
            SetRow(hdr, 0);
            shell.Children.Add(hdr);

            bool isInteractiveWorldGlobePanel = string.Equals(def.Id, PanelWorldMap, StringComparison.OrdinalIgnoreCase);
            Grid bodyHost = new Grid
            {
                Margin = isInteractiveWorldGlobePanel ? new Thickness(4, 3, 4, 4) : new Thickness(7, 5, 7, 6),
                Background = Brushes.Transparent,
                Cursor = Cursors.Hand,
                ToolTip = def.Subtitle
            };
            if (!isInteractiveWorldGlobePanel)
            {
                WidgetTheme.WireSafeSingleClick(
                    bodyHost,
                    delegate
                    {
                        if (IsWithinFullPageGlobeExitCooldown() || _isWorldGlobeFullPage) return;
                        if (def.OnDrillDown != null) def.OnDrillDown();
                    },
                    false,
                    true);
            }
            SetRow(bodyHost, 1);
            shell.Children.Add(bodyHost);

            // Smooth 1:1 Header Drag-Move measured against stationary _stageHost
            WirePanelDragMove(slot, hdr, outer);

            // Stationary-reference Left, Right, Bottom, Bottom-Left & Bottom-Right Magnetic Resize Grips (zero Thumb feedback jitter!)
            Grid overlay = new Grid();
            overlay.Children.Add(shell);

            Border leftGrip = MakeResizeHitZone(7, double.NaN, HorizontalAlignment.Left, VerticalAlignment.Stretch, new Thickness(0, 26, 0, 12), Cursors.SizeWE);
            WireStationaryPanelResizeGrip(slot, outer, leftGrip, -1, 0);
            overlay.Children.Add(leftGrip);

            Border rightGrip = MakeResizeHitZone(7, double.NaN, HorizontalAlignment.Right, VerticalAlignment.Stretch, new Thickness(0, 26, 0, 12), Cursors.SizeWE);
            WireStationaryPanelResizeGrip(slot, outer, rightGrip, 1, 0);
            overlay.Children.Add(rightGrip);

            Border bottomGrip = MakeResizeHitZone(double.NaN, 7, HorizontalAlignment.Stretch, VerticalAlignment.Bottom, new Thickness(12, 0, 12, 0), Cursors.SizeNS);
            WireStationaryPanelResizeGrip(slot, outer, bottomGrip, 0, 1);
            overlay.Children.Add(bottomGrip);

            Border bottomLeftGrip = MakeResizeHitZone(13, 13, HorizontalAlignment.Left, VerticalAlignment.Bottom, new Thickness(0), Cursors.SizeNESW);
            WireStationaryPanelResizeGrip(slot, outer, bottomLeftGrip, -1, 1);
            overlay.Children.Add(bottomLeftGrip);

            Grid cornerHost = new Grid
            {
                Width = 15,
                Height = 15,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Bottom,
                Background = Brushes.Transparent,
                Cursor = Cursors.SizeNWSE
            };
            cornerHost.Children.Add(new TextBlock
            {
                Text = "◢",
                FontFamily = WidgetTheme.FontMono,
                FontSize = 9.5,
                Foreground = def.AccentBrush,
                Opacity = 0.72,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Bottom,
                Margin = new Thickness(0, 0, 2, 1),
                IsHitTestVisible = false
            });
            WireStationaryPanelResizeGrip(slot, outer, cornerHost, 1, 1);
            overlay.Children.Add(cornerHost);

            outer.Child = overlay;
            slot.OuterCard = outer;
            slot.BodyHost = bodyHost;
            Panel.SetZIndex(outer, 20);
            return slot;
        }

        private static Border MakeResizeHitZone(double w, double h, HorizontalAlignment ha, VerticalAlignment va, Thickness margin, Cursor cur)
        {
            Border b = new Border
            {
                Background = Brushes.Transparent,
                HorizontalAlignment = ha,
                VerticalAlignment = va,
                Margin = margin,
                Cursor = cur
            };
            if (!double.IsNaN(w)) b.Width = w;
            if (!double.IsNaN(h)) b.Height = h;
            return b;
        }

        private void WirePanelDragMove(PanelRuntimeSlot slot, Border hdr, Border outer)
        {
            bool dragging = false;
            Point downStagePt = new Point();
            Rect startRect = Rect.Empty;

            Action finishDrag = delegate
            {
                if (!dragging) return;
                dragging = false;
                _isInteractiveDragOrResizeActive = false;
                HideSnapGuides();
                Panel.SetZIndex(outer, 20);
                outer.BorderBrush = SurfaceThemePalette.Resolve("page.dashboard").ShadedInnerCardBorder;

                double stageW;
                double stageH;
                GetEffectiveStageViewport(out stageW, out stageH);
                _hasCustomLayoutLoaded = true;
                CaptureAllNormalizedRatios(stageW, stageH);
                PersistPanelSlotsToSettings(true);
                UpdateCanvasScrollExtent(stageW, stageH);
            };

            hdr.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                DependencyObject dep = e.OriginalSource as DependencyObject;
                while (dep != null && !ReferenceEquals(dep, hdr))
                {
                    if (dep is Button) return;
                    dep = VisualTreeHelper.GetParent(dep);
                }
                e.Handled = true;
                dragging = true;
                _isInteractiveDragOrResizeActive = true;
                downStagePt = e.GetPosition(_stageHost);
                startRect = slot.Bounds;
                Panel.SetZIndex(outer, 140);
                outer.BorderBrush = BrushDragPreviewBorder;
                hdr.CaptureMouse();
            };

            hdr.MouseMove += delegate(object s, MouseEventArgs e)
            {
                if (!dragging) return;
                if (e.LeftButton != MouseButtonState.Pressed)
                {
                    hdr.ReleaseMouseCapture();
                    finishDrag();
                    return;
                }

                double stageW;
                double stageH;
                GetEffectiveStageViewport(out stageW, out stageH);

                Point curStagePt = e.GetPosition(_stageHost);
                double candX = Math.Max(0.0, startRect.Left + (curStagePt.X - downStagePt.X));
                double candY = Math.Max(0.0, startRect.Top + (curStagePt.Y - downStagePt.Y));

                double snapX;
                double snapY;
                double? gx;
                double? gy;
                ComputeMagneticPanelMoveSnap(
                    slot.Def.Id,
                    new Rect(candX, candY, startRect.Width, startRect.Height),
                    stageW,
                    stageH,
                    out snapX,
                    out snapY,
                    out gx,
                    out gy);

                slot.Bounds = new Rect(Math.Round(snapX), Math.Round(snapY), startRect.Width, startRect.Height);
                ApplySlotBounds(slot);
                ShowSnapGuides(gx, gy, stageW, stageH);
            };

            hdr.MouseLeftButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                if (!dragging) return;
                hdr.ReleaseMouseCapture();
                finishDrag();
                e.Handled = true;
            };

            hdr.LostMouseCapture += delegate
            {
                finishDrag();
            };
        }

        private void WireStationaryPanelResizeGrip(PanelRuntimeSlot slot, Border outer, UIElement grip, int dirX, int dirY)
        {
            bool resizing = false;
            Point downStagePt = new Point();
            Rect startRect = Rect.Empty;

            Action finishResize = delegate
            {
                if (!resizing) return;
                resizing = false;
                _isInteractiveDragOrResizeActive = false;
                HideSnapGuides();
                Panel.SetZIndex(outer, 20);
                outer.BorderBrush = SurfaceThemePalette.Resolve("page.dashboard").ShadedInnerCardBorder;

                double stageW;
                double stageH;
                GetEffectiveStageViewport(out stageW, out stageH);
                _hasCustomLayoutLoaded = true;
                CaptureAllNormalizedRatios(stageW, stageH);
                PersistPanelSlotsToSettings(true);
                UpdateCanvasScrollExtent(stageW, stageH);
                RenderSinglePanel(slot);
            };

            grip.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                e.Handled = true;
                resizing = true;
                _isInteractiveDragOrResizeActive = true;
                downStagePt = e.GetPosition(_stageHost);
                startRect = slot.Bounds;
                Panel.SetZIndex(outer, 140);
                outer.BorderBrush = BrushDragPreviewBorder;
                grip.CaptureMouse();
            };

            grip.MouseMove += delegate(object s, MouseEventArgs e)
            {
                if (!resizing) return;
                if (e.LeftButton != MouseButtonState.Pressed)
                {
                    grip.ReleaseMouseCapture();
                    finishResize();
                    return;
                }

                double stageW;
                double stageH;
                GetEffectiveStageViewport(out stageW, out stageH);

                Point curPt = e.GetPosition(_stageHost);
                double dx = curPt.X - downStagePt.X;
                double dy = curPt.Y - downStagePt.Y;

                double newLeft = startRect.Left;
                double newTop = startRect.Top;
                double newWidth = startRect.Width;
                double newHeight = startRect.Height;
                double? gx = null;
                double? gy = null;

                if (dirX > 0)
                {
                    double rawW = WidgetTheme.ClampSafe(startRect.Width + dx, MinPanelWidthPx, Math.Max(stageW, 2800.0));
                    double snapW;
                    ComputeMagneticRightEdgeSnap(slot.Def.Id, startRect.Left, startRect.Top, startRect.Height, rawW, stageW, out snapW, out gx);
                    newWidth = Math.Round(snapW);
                }
                else if (dirX < 0)
                {
                    double maxLeft = startRect.Right - MinPanelWidthPx;
                    double rawLeft = WidgetTheme.ClampSafe(startRect.Left + dx, 0.0, Math.Max(0.0, maxLeft));
                    double snapLeft;
                    ComputeMagneticLeftEdgeSnap(slot.Def.Id, startRect.Right, startRect.Top, startRect.Height, rawLeft, out snapLeft, out gx);
                    newLeft = Math.Round(snapLeft);
                    newWidth = Math.Max(MinPanelWidthPx, Math.Round(startRect.Right - newLeft));
                }

                if (dirY > 0)
                {
                    double rawH = WidgetTheme.ClampSafe(startRect.Height + dy, MinPanelHeightPx, Math.Max(stageH, 2000.0));
                    double snapH;
                    ComputeMagneticBottomEdgeSnap(slot.Def.Id, newLeft, startRect.Top, newWidth, rawH, stageH, out snapH, out gy);
                    newHeight = Math.Round(snapH);
                }

                Rect updated = new Rect(newLeft, newTop, newWidth, newHeight);
                if (updated != slot.Bounds)
                {
                    slot.Bounds = updated;
                    ApplySlotBounds(slot);
                    QueueRenderSinglePanel(slot);
                }
                ShowSnapGuides(gx, gy, stageW, stageH);
            };

            grip.MouseLeftButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                if (!resizing) return;
                grip.ReleaseMouseCapture();
                finishResize();
                e.Handled = true;
            };

            grip.LostMouseCapture += delegate
            {
                finishResize();
            };
        }

        private void QueueRenderSinglePanel(PanelRuntimeSlot slot)
        {
            if (slot == null || slot.RenderQueued) return;
            slot.RenderQueued = true;
            Dispatcher.BeginInvoke(DispatcherPriority.Render, new Action(delegate
            {
                slot.RenderQueued = false;
                if (slot.OuterCard != null && slot.OuterCard.Visibility == Visibility.Visible)
                {
                    RenderSinglePanel(slot);
                }
            }));
        }

        public void ComputeMagneticPanelMoveSnap(
            string movingPanelId,
            Rect candidate,
            out double snappedLeft,
            out double snappedTop,
            out double? guideX,
            out double? guideY)
        {
            double stageW;
            double stageH;
            GetEffectiveStageViewport(out stageW, out stageH);
            ComputeMagneticPanelMoveSnap(movingPanelId, candidate, stageW, stageH, out snappedLeft, out snappedTop, out guideX, out guideY);
        }

        public void ComputeMagneticPanelMoveSnap(
            string movingPanelId,
            Rect candidate,
            double stageW,
            double stageH,
            out double snappedLeft,
            out double snappedTop,
            out double? guideX,
            out double? guideY)
        {
            // Smooth 1:1 baseline (zero coarse grid stepping!)
            snappedLeft = candidate.Left;
            snappedTop = candidate.Top;
            guideX = null;
            guideY = null;

            double bestScoreX = MagneticEdgeSnapPx + 0.5;
            double bestScoreY = MagneticEdgeSnapPx + 0.5;
            PanelRuntimeSlot dockedSideNeighbor = null;
            PanelRuntimeSlot dockedVerticalNeighbor = null;

            // 1. Magnetic snap to outer Dashboard viewing area borders (0, 0, stageW, stageH) so panels fill full width/height cleanly
            if (Math.Abs(candidate.Left - 0.0) <= MagneticEdgeSnapPx)
            {
                bestScoreX = Math.Abs(candidate.Left);
                snappedLeft = 0.0;
                guideX = 0.0;
            }
            double rightBorderLeft = Math.Max(0.0, stageW - candidate.Width);
            if (stageW >= candidate.Width && Math.Abs(candidate.Left - rightBorderLeft) <= MagneticEdgeSnapPx && Math.Abs(candidate.Left - rightBorderLeft) < bestScoreX)
            {
                bestScoreX = Math.Abs(candidate.Left - rightBorderLeft);
                snappedLeft = rightBorderLeft;
                guideX = stageW;
            }

            if (Math.Abs(candidate.Top - 0.0) <= MagneticEdgeSnapPx)
            {
                bestScoreY = Math.Abs(candidate.Top);
                snappedTop = 0.0;
                guideY = 0.0;
            }
            double bottomBorderTop = Math.Max(0.0, stageH - candidate.Height);
            if (stageH >= candidate.Height && Math.Abs(candidate.Top - bottomBorderTop) <= MagneticEdgeSnapPx && Math.Abs(candidate.Top - bottomBorderTop) < bestScoreY)
            {
                bestScoreY = Math.Abs(candidate.Top - bottomBorderTop);
                snappedTop = bottomBorderTop;
                guideY = stageH;
            }

            // 2. Neighbor-aware magnetic snapping:
            //    Side-by-side adjacency (Left == other.Right + Gap, Right == other.Left - Gap) ONLY activates for panels in the same/overlapping vertical band!
            //    Vertical stacking adjacency (Top == other.Bottom + Gap, Bottom == other.Top - Gap) ONLY activates for panels in the same/overlapping horizontal band!
            foreach (KeyValuePair<string, PanelRuntimeSlot> kv in _slots)
            {
                if (string.Equals(kv.Key, movingPanelId, StringComparison.OrdinalIgnoreCase)) continue;
                PanelRuntimeSlot other = kv.Value;
                if (other == null || other.OuterCard.Visibility != Visibility.Visible) continue;
                Rect o = other.Bounds;

                bool yBandNear = RangesOverlapOrNear(candidate.Top, candidate.Bottom, o.Top, o.Bottom, 64.0);
                bool xBandNear = RangesOverlapOrNear(candidate.Left, candidate.Right, o.Left, o.Right, 64.0);

                if (yBandNear)
                {
                    // Direct side-by-side magnet docking into adjacent panel
                    double dockRightOfOther = o.Right + GridGapPx;
                    double dRight = Math.Abs(candidate.Left - dockRightOfOther);
                    if (dockRightOfOther >= 0.0 && dRight <= MagneticEdgeSnapPx && dRight < bestScoreX)
                    {
                        bestScoreX = dRight;
                        snappedLeft = dockRightOfOther;
                        guideX = o.Right + (GridGapPx * 0.5);
                        dockedSideNeighbor = other;
                    }

                    double dockLeftOfOther = o.Left - GridGapPx - candidate.Width;
                    double dLeft = Math.Abs(candidate.Left - dockLeftOfOther);
                    if (dockLeftOfOther >= 0.0 && dLeft <= MagneticEdgeSnapPx && dLeft < bestScoreX)
                    {
                        bestScoreX = dLeft;
                        snappedLeft = dockLeftOfOther;
                        guideX = o.Left - (GridGapPx * 0.5);
                        dockedSideNeighbor = other;
                    }
                }

                // Shared column edge alignment (Left-to-Left or Right-to-Right) for vertically adjacent panels
                if (xBandNear || RangesOverlapOrNear(candidate.Top, candidate.Bottom, o.Top, o.Bottom, 220.0))
                {
                    double dAlignL = Math.Abs(candidate.Left - o.Left);
                    if (dAlignL <= MagneticEdgeSnapPx * 0.75 && (dAlignL + 3.0) < bestScoreX)
                    {
                        bestScoreX = dAlignL + 3.0;
                        snappedLeft = o.Left;
                        guideX = o.Left;
                    }

                    double alignRightLeft = o.Right - candidate.Width;
                    double dAlignR = Math.Abs(candidate.Left - alignRightLeft);
                    if (alignRightLeft >= 0.0 && dAlignR <= MagneticEdgeSnapPx * 0.75 && (dAlignR + 3.0) < bestScoreX)
                    {
                        bestScoreX = dAlignR + 3.0;
                        snappedLeft = alignRightLeft;
                        guideX = o.Right;
                    }
                }

                if (xBandNear)
                {
                    // Direct top/bottom magnet stacking into panel above or below
                    double dockBelowOther = o.Bottom + GridGapPx;
                    double dBelow = Math.Abs(candidate.Top - dockBelowOther);
                    if (dockBelowOther >= 0.0 && dBelow <= MagneticEdgeSnapPx && dBelow < bestScoreY)
                    {
                        bestScoreY = dBelow;
                        snappedTop = dockBelowOther;
                        guideY = o.Bottom + (GridGapPx * 0.5);
                        dockedVerticalNeighbor = other;
                    }

                    double dockAboveOther = o.Top - GridGapPx - candidate.Height;
                    double dAbove = Math.Abs(candidate.Top - dockAboveOther);
                    if (dockAboveOther >= 0.0 && dAbove <= MagneticEdgeSnapPx && dAbove < bestScoreY)
                    {
                        bestScoreY = dAbove;
                        snappedTop = dockAboveOther;
                        guideY = o.Top - (GridGapPx * 0.5);
                        dockedVerticalNeighbor = other;
                    }
                }

                // Shared row edge alignment (Top-to-Top or Bottom-to-Bottom) for horizontally adjacent panels
                if (yBandNear)
                {
                    double dAlignT = Math.Abs(candidate.Top - o.Top);
                    if (dAlignT <= MagneticEdgeSnapPx && dAlignT < bestScoreY)
                    {
                        bestScoreY = dAlignT;
                        snappedTop = o.Top;
                        guideY = o.Top;
                    }

                    double alignBotTop = o.Bottom - candidate.Height;
                    double dAlignB = Math.Abs(candidate.Top - alignBotTop);
                    if (alignBotTop >= 0.0 && dAlignB <= MagneticEdgeSnapPx && dAlignB < bestScoreY)
                    {
                        bestScoreY = dAlignB;
                        snappedTop = alignBotTop;
                        guideY = o.Bottom;
                    }
                }
            }

            // 3. Magnetic corner click-in: when snapping directly beside a neighbor, also snap Top/Bottom flush if close!
            if (dockedSideNeighbor != null)
            {
                Rect nb = dockedSideNeighbor.Bounds;
                if (Math.Abs(candidate.Top - nb.Top) <= MagneticEdgeSnapPx)
                {
                    snappedTop = nb.Top;
                    guideY = nb.Top;
                }
                else if (Math.Abs((candidate.Top + candidate.Height) - nb.Bottom) <= MagneticEdgeSnapPx && (nb.Bottom - candidate.Height) >= 0.0)
                {
                    snappedTop = nb.Bottom - candidate.Height;
                    guideY = nb.Bottom;
                }
            }
            if (dockedVerticalNeighbor != null)
            {
                Rect nb = dockedVerticalNeighbor.Bounds;
                if (Math.Abs(candidate.Left - nb.Left) <= MagneticEdgeSnapPx)
                {
                    snappedLeft = nb.Left;
                    guideX = nb.Left;
                }
                else if (Math.Abs((candidate.Left + candidate.Width) - nb.Right) <= MagneticEdgeSnapPx && (nb.Right - candidate.Width) >= 0.0)
                {
                    snappedLeft = nb.Right - candidate.Width;
                    guideX = nb.Right;
                }
            }
        }

        private void ComputeMagneticRightEdgeSnap(
            string resizingId,
            double left,
            double top,
            double height,
            double rawW,
            double stageW,
            out double snappedW,
            out double? guideX)
        {
            snappedW = rawW;
            guideX = null;
            double candRight = left + rawW;
            double bestD = MagneticEdgeSnapPx + 0.5;

            // Snap right edge directly to full Dashboard stage width!
            if ((stageW - left) >= MinPanelWidthPx && Math.Abs(candRight - stageW) <= MagneticEdgeSnapPx)
            {
                bestD = Math.Abs(candRight - stageW);
                snappedW = stageW - left;
                guideX = stageW;
            }

            foreach (KeyValuePair<string, PanelRuntimeSlot> kv in _slots)
            {
                if (string.Equals(kv.Key, resizingId, StringComparison.OrdinalIgnoreCase)) continue;
                PanelRuntimeSlot other = kv.Value;
                if (other == null || other.OuterCard.Visibility != Visibility.Visible) continue;
                Rect o = other.Bounds;

                // Snap flush against neighbor's Left edge (- GridGapPx) when in overlapping Y band
                if (RangesOverlapOrNear(top, top + height, o.Top, o.Bottom, 48.0))
                {
                    double targetR = o.Left - GridGapPx;
                    double wCand = targetR - left;
                    double d = Math.Abs(candRight - targetR);
                    if (wCand >= MinPanelWidthPx && d <= MagneticEdgeSnapPx && d < bestD)
                    {
                        bestD = d;
                        snappedW = wCand;
                        guideX = o.Left - (GridGapPx * 0.5);
                    }
                }

                // Align Right edge with panel above/below
                double wAlign = o.Right - left;
                double dAlign = Math.Abs(candRight - o.Right);
                if (wAlign >= MinPanelWidthPx && dAlign <= MagneticEdgeSnapPx * 0.8 && dAlign < bestD)
                {
                    bestD = dAlign;
                    snappedW = wAlign;
                    guideX = o.Right;
                }
            }
        }

        private void ComputeMagneticLeftEdgeSnap(
            string resizingId,
            double fixedRight,
            double top,
            double height,
            double rawLeft,
            out double snappedLeft,
            out double? guideX)
        {
            snappedLeft = rawLeft;
            guideX = null;
            double bestD = MagneticEdgeSnapPx + 0.5;

            if (fixedRight >= MinPanelWidthPx && Math.Abs(rawLeft - 0.0) <= MagneticEdgeSnapPx)
            {
                bestD = Math.Abs(rawLeft);
                snappedLeft = 0.0;
                guideX = 0.0;
            }

            foreach (KeyValuePair<string, PanelRuntimeSlot> kv in _slots)
            {
                if (string.Equals(kv.Key, resizingId, StringComparison.OrdinalIgnoreCase)) continue;
                PanelRuntimeSlot other = kv.Value;
                if (other == null || other.OuterCard.Visibility != Visibility.Visible) continue;
                Rect o = other.Bounds;

                if (RangesOverlapOrNear(top, top + height, o.Top, o.Bottom, 48.0))
                {
                    double targetL = o.Right + GridGapPx;
                    double d = Math.Abs(rawLeft - targetL);
                    if ((fixedRight - targetL) >= MinPanelWidthPx && d <= MagneticEdgeSnapPx && d < bestD)
                    {
                        bestD = d;
                        snappedLeft = targetL;
                        guideX = o.Right + (GridGapPx * 0.5);
                    }
                }

                double dAlign = Math.Abs(rawLeft - o.Left);
                if ((fixedRight - o.Left) >= MinPanelWidthPx && dAlign <= MagneticEdgeSnapPx * 0.8 && dAlign < bestD)
                {
                    bestD = dAlign;
                    snappedLeft = o.Left;
                    guideX = o.Left;
                }
            }
        }

        private void ComputeMagneticBottomEdgeSnap(
            string resizingId,
            double left,
            double top,
            double width,
            double rawH,
            double stageH,
            out double snappedH,
            out double? guideY)
        {
            snappedH = rawH;
            guideY = null;
            double candBottom = top + rawH;
            double bestD = MagneticEdgeSnapPx + 0.5;

            // Snap bottom edge directly to full Dashboard stage height!
            if ((stageH - top) >= MinPanelHeightPx && Math.Abs(candBottom - stageH) <= MagneticEdgeSnapPx)
            {
                bestD = Math.Abs(candBottom - stageH);
                snappedH = stageH - top;
                guideY = stageH;
            }

            foreach (KeyValuePair<string, PanelRuntimeSlot> kv in _slots)
            {
                if (string.Equals(kv.Key, resizingId, StringComparison.OrdinalIgnoreCase)) continue;
                PanelRuntimeSlot other = kv.Value;
                if (other == null || other.OuterCard.Visibility != Visibility.Visible) continue;
                Rect o = other.Bounds;

                if (RangesOverlapOrNear(left, left + width, o.Left, o.Right, 48.0))
                {
                    double targetB = o.Top - GridGapPx;
                    double hCand = targetB - top;
                    double d = Math.Abs(candBottom - targetB);
                    if (hCand >= MinPanelHeightPx && d <= MagneticEdgeSnapPx && d < bestD)
                    {
                        bestD = d;
                        snappedH = hCand;
                        guideY = o.Top - (GridGapPx * 0.5);
                    }
                }

                double hAlign = o.Bottom - top;
                double dAlign = Math.Abs(candBottom - o.Bottom);
                if (hAlign >= MinPanelHeightPx && dAlign <= MagneticEdgeSnapPx * 0.8 && dAlign < bestD)
                {
                    bestD = dAlign;
                    snappedH = hAlign;
                    guideY = o.Bottom;
                }
            }
        }

        private static bool RangesOverlapOrNear(double a0, double a1, double b0, double b1, double tolerance)
        {
            return (a0 - tolerance) <= b1 && (b0 - tolerance) <= a1;
        }

        private void ShowSnapGuides(double? gx, double? gy, double stageW, double stageH)
        {
            double maxW = Math.Max(stageW, _panelCanvas.Width);
            double maxH = Math.Max(stageH, _panelCanvas.Height);
            if (gx.HasValue)
            {
                _snapGuideV.X1 = gx.Value;
                _snapGuideV.X2 = gx.Value;
                _snapGuideV.Y1 = 0;
                _snapGuideV.Y2 = maxH;
                _snapGuideV.Visibility = Visibility.Visible;
            }
            else
            {
                _snapGuideV.Visibility = Visibility.Collapsed;
            }

            if (gy.HasValue)
            {
                _snapGuideH.Y1 = gy.Value;
                _snapGuideH.Y2 = gy.Value;
                _snapGuideH.X1 = 0;
                _snapGuideH.X2 = maxW;
                _snapGuideH.Visibility = Visibility.Visible;
            }
            else
            {
                _snapGuideH.Visibility = Visibility.Collapsed;
            }
        }

        private void HideSnapGuides()
        {
            if (_snapGuideV != null) _snapGuideV.Visibility = Visibility.Collapsed;
            if (_snapGuideH != null) _snapGuideH.Visibility = Visibility.Collapsed;
        }

        private void ApplySlotBounds(PanelRuntimeSlot slot)
        {
            if (slot == null || slot.OuterCard == null) return;
            slot.OuterCard.Width = Math.Max(MinPanelWidthPx, slot.Bounds.Width);
            slot.OuterCard.Height = Math.Max(MinPanelHeightPx, slot.Bounds.Height);
            Canvas.SetLeft(slot.OuterCard, slot.Bounds.Left);
            Canvas.SetTop(slot.OuterCard, slot.Bounds.Top);
        }

        private void CaptureAllNormalizedRatios(double stageW, double stageH)
        {
            double sw = Math.Max(520.0, stageW);
            double sh = Math.Max(300.0, stageH);
            foreach (KeyValuePair<string, PanelRuntimeSlot> kv in _slots)
            {
                PanelRuntimeSlot slot = kv.Value;
                if (slot == null) continue;
                slot.NormX = WidgetTheme.ClampSafe(slot.Bounds.Left / sw, 0.0, 0.96);
                slot.NormY = WidgetTheme.ClampSafe(slot.Bounds.Top / sh, 0.0, 0.96);
                slot.NormW = WidgetTheme.ClampSafe(slot.Bounds.Width / sw, 0.12, 1.0);
                slot.NormH = WidgetTheme.ClampSafe(slot.Bounds.Height / sh, 0.12, 1.0);
            }
        }

        private void ProjectCustomPanelsToViewport(double stageW, double stageH)
        {
            double sw = Math.Max(560.0, stageW);
            double sh = Math.Max(340.0, stageH);

            foreach (KeyValuePair<string, PanelRuntimeSlot> kv in _slots)
            {
                PanelRuntimeSlot slot = kv.Value;
                if (slot == null) continue;
                if (slot.NormW <= 0.01 || slot.NormH <= 0.01)
                {
                    slot.NormX = WidgetTheme.ClampSafe(slot.Bounds.Left / sw, 0.0, 0.95);
                    slot.NormY = WidgetTheme.ClampSafe(slot.Bounds.Top / sh, 0.0, 0.95);
                    slot.NormW = WidgetTheme.ClampSafe(slot.Bounds.Width / sw, 0.15, 1.0);
                    slot.NormH = WidgetTheme.ClampSafe(slot.Bounds.Height / sh, 0.15, 1.0);
                }

                double x = Math.Round(slot.NormX * sw);
                double y = Math.Round(slot.NormY * sh);
                double w = Math.Max(MinPanelWidthPx, Math.Round(slot.NormW * sw));
                double h = Math.Max(MinPanelHeightPx, Math.Round(slot.NormH * sh));

                // Stitch panels docked at the right/bottom viewport edge cleanly to stageW / stageH with zero gap
                if (slot.NormX + slot.NormW >= 0.985)
                {
                    w = Math.Max(MinPanelWidthPx, sw - x);
                }
                else if (x + w > sw)
                {
                    x = Math.Max(0.0, sw - w);
                }

                if (slot.NormY + slot.NormH >= 0.985)
                {
                    h = Math.Max(MinPanelHeightPx, sh - y);
                }
                else if (y + h > sh)
                {
                    y = Math.Max(0.0, sh - h);
                }

                slot.Bounds = new Rect(x, y, w, h);
                ApplySlotBounds(slot);
            }
        }

        private void LoadOrArrangePanels(bool initial)
        {
            double stageW;
            double stageH;
            GetEffectiveStageViewport(out stageW, out stageH);

            List<DashboardPanelSlotConfig> saved = UserDisplaySettings.Current.DashboardPanels;
            if (saved != null && saved.Count > 0)
            {
                bool hasCustomCoords = false;
                for (int i = 0; i < saved.Count; i++)
                {
                    DashboardPanelSlotConfig cfg = saved[i];
                    PanelRuntimeSlot slot;
                    if (cfg != null && !string.IsNullOrEmpty(cfg.PanelId) && _slots.TryGetValue(cfg.PanelId, out slot))
                    {
                        slot.IsVisible = cfg.IsVisible;
                        if (cfg.NormW > 0.02 && cfg.NormH > 0.02)
                        {
                            hasCustomCoords = true;
                            slot.NormX = cfg.NormX;
                            slot.NormY = cfg.NormY;
                            slot.NormW = cfg.NormW;
                            slot.NormH = cfg.NormH;
                        }
                        else if (cfg.Width >= MinPanelWidthPx && cfg.Height >= MinPanelHeightPx)
                        {
                            slot.Bounds = new Rect(cfg.X, cfg.Y, cfg.Width, cfg.Height);
                            ApplySlotBounds(slot);
                        }
                    }
                }

                _hasCustomLayoutLoaded = hasCustomCoords;
                if (_hasCustomLayoutLoaded)
                {
                    ProjectCustomPanelsToViewport(stageW, stageH);
                }
                else
                {
                    ArrangeDefaultResponsiveGrid(stageW, stageH);
                }
            }
            else
            {
                _hasCustomLayoutLoaded = false;
                ArrangeDefaultResponsiveGrid(stageW, stageH);
            }
            SyncActiveTierGating();
        }

        private bool IsPanelCurrentlyShown(string id, int tier)
        {
            PanelRuntimeSlot s;
            if (!_slots.TryGetValue(id, out s) || s == null) return false;
            return s.IsVisible && tier >= s.Def.RequiredTierLevel;
        }

        /// <summary>
        /// Lays out all active visible panels edge-to-edge across 100% of stageW and stageH (zero wasted space):
        /// - Top compact KPI Pulse bar (~90px)
        /// - Hero Middle Row (~57% of remaining height): World Map (largest window ~55%) + Process &amp; Service Flow Map (second largest ~45%)
        /// - Bottom Row (~43% of remaining height): Connection &amp; Data Usage Heatmap (1.3x width) + Blocked Threats + 3-Layer WHOIS/DNS + Sandbox Pulse.
        /// If any panel or row is hidden, its neighbors automatically expand to fill 100% of width and height!
        /// </summary>
        private void ArrangeDefaultResponsiveGrid(double stageW, double stageH)
        {
            int tier = _getActiveTierLevel();
            double usableW = Math.Max(560.0, Math.Floor(stageW));
            double usableH = Math.Max(340.0, Math.Floor(stageH));

            bool showKpi = IsPanelCurrentlyShown(PanelKpiPulse, tier);

            List<string> heroRow = new List<string>();
            if (IsPanelCurrentlyShown(PanelWorldMap, tier)) heroRow.Add(PanelWorldMap);
            if (IsPanelCurrentlyShown(PanelProcessFlow, tier)) heroRow.Add(PanelProcessFlow);
            // On STANDARD tier (where ProcessFlow is hidden), promote DataHeatmap into the Hero Row beside WorldMap
            bool promotedHeatmapToHero = false;
            if (heroRow.Count == 1 && tier < 2 && IsPanelCurrentlyShown(PanelDataHeatmap, tier))
            {
                heroRow.Add(PanelDataHeatmap);
                promotedHeatmapToHero = true;
            }

            List<string> bottomRow = new List<string>();
            if (!promotedHeatmapToHero && IsPanelCurrentlyShown(PanelDataHeatmap, tier)) bottomRow.Add(PanelDataHeatmap);
            if (IsPanelCurrentlyShown(PanelThreatLedger, tier)) bottomRow.Add(PanelThreatLedger);
            if (IsPanelCurrentlyShown(PanelDomainInfra, tier)) bottomRow.Add(PanelDomainInfra);
            if (IsPanelCurrentlyShown(PanelSandboxPulse, tier)) bottomRow.Add(PanelSandboxPulse);

            int activeBandCount = (showKpi ? 1 : 0) + (heroRow.Count > 0 ? 1 : 0) + (bottomRow.Count > 0 ? 1 : 0);
            if (activeBandCount == 0) return;

            double totalGapsH = GridGapPx * (activeBandCount - 1);
            double availContentH = Math.Max(260.0, usableH - totalGapsH);

            double kpiH = 0.0;
            if (showKpi)
            {
                kpiH = (heroRow.Count == 0 && bottomRow.Count == 0)
                    ? availContentH
                    : WidgetTheme.ClampSafe(Math.Round(availContentH * 0.155), 86.0, 106.0);
            }

            double remAfterKpi = Math.Max(160.0, availContentH - kpiH);
            double heroH = 0.0;
            double bottomH = 0.0;
            if (heroRow.Count > 0 && bottomRow.Count > 0)
            {
                // World Map + Process & Service Flow Map get the largest vertical share (~58% of map/detail space!)
                heroH = Math.Round(remAfterKpi * 0.58);
                bottomH = Math.Max(MinPanelHeightPx, remAfterKpi - heroH);
            }
            else if (heroRow.Count > 0)
            {
                heroH = remAfterKpi;
            }
            else if (bottomRow.Count > 0)
            {
                bottomH = remAfterKpi;
            }

            double curY = 0.0;
            if (showKpi)
            {
                SetSlotDefaultRect(PanelKpiPulse, 0.0, curY, usableW, kpiH);
                curY += kpiH + GridGapPx;
            }

            if (heroRow.Count > 0)
            {
                if (heroRow.Count == 1)
                {
                    SetSlotDefaultRect(heroRow[0], 0.0, curY, usableW, heroH);
                }
                else
                {
                    // World Map is the largest window (~54.5%), Process & Service Flow Map is the second largest (~45.5%)
                    double leftW = Math.Round((usableW - GridGapPx) * 0.545);
                    double rightW = Math.Max(MinPanelWidthPx, usableW - GridGapPx - leftW);
                    SetSlotDefaultRect(heroRow[0], 0.0, curY, leftW, heroH);
                    SetSlotDefaultRect(heroRow[1], leftW + GridGapPx, curY, rightW, heroH);
                }
                curY += heroH + GridGapPx;
            }

            if (bottomRow.Count > 0)
            {
                double finalRowH = Math.Max(MinPanelHeightPx, usableH - curY);
                double totalWeight = 0.0;
                double[] weights = new double[bottomRow.Count];
                for (int i = 0; i < bottomRow.Count; i++)
                {
                    // Give Data Usage Heatmap 1.32x width so per-connection & timeframe heat tiles breathe cleanly
                    weights[i] = string.Equals(bottomRow[i], PanelDataHeatmap, StringComparison.OrdinalIgnoreCase) ? 1.32 : 1.0;
                    totalWeight += weights[i];
                }

                double usableRowW = Math.Max(MinPanelWidthPx, usableW - (GridGapPx * (bottomRow.Count - 1)));
                double curX = 0.0;
                for (int i = 0; i < bottomRow.Count; i++)
                {
                    double w = (i == bottomRow.Count - 1)
                        ? Math.Max(MinPanelWidthPx, usableW - curX)
                        : Math.Max(MinPanelWidthPx, Math.Round(usableRowW * (weights[i] / totalWeight)));
                    SetSlotDefaultRect(bottomRow[i], curX, curY, w, finalRowH);
                    curX += w + GridGapPx;
                }
            }

            CaptureAllNormalizedRatios(usableW, usableH);
        }

        private void SetSlotDefaultRect(string id, double x, double y, double w, double h)
        {
            PanelRuntimeSlot slot;
            if (_slots.TryGetValue(id, out slot))
            {
                slot.Bounds = new Rect(Math.Round(x), Math.Round(y), Math.Round(w), Math.Round(h));
                ApplySlotBounds(slot);
            }
        }

        private void PersistPanelSlotsToSettings(bool includeCustomCoordinates)
        {
            List<DashboardPanelSlotConfig> list = new List<DashboardPanelSlotConfig>(_panelDefs.Count);
            for (int i = 0; i < _panelDefs.Count; i++)
            {
                PanelRuntimeSlot slot = _slots[_panelDefs[i].Id];
                list.Add(new DashboardPanelSlotConfig
                {
                    PanelId = slot.Def.Id,
                    IsVisible = slot.IsVisible,
                    X = slot.Bounds.Left,
                    Y = slot.Bounds.Top,
                    Width = slot.Bounds.Width,
                    Height = slot.Bounds.Height,
                    NormX = includeCustomCoordinates ? slot.NormX : 0.0,
                    NormY = includeCustomCoordinates ? slot.NormY : 0.0,
                    NormW = includeCustomCoordinates ? slot.NormW : 0.0,
                    NormH = includeCustomCoordinates ? slot.NormH : 0.0
                });
            }
            UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
            {
                s.DashboardSchemaVersion = UserDisplaySettings.CurrentDashboardSchemaVersion;
                s.DashboardPanels = list;
            }, false);
        }

        private void UpdateCanvasScrollExtent(double stageW, double stageH)
        {
            if (_panelCanvas == null) return;
            double maxR = stageW;
            double maxB = stageH;
            foreach (KeyValuePair<string, PanelRuntimeSlot> kv in _slots)
            {
                PanelRuntimeSlot s = kv.Value;
                if (s != null && s.OuterCard.Visibility == Visibility.Visible)
                {
                    if (s.Bounds.Right > maxR) maxR = s.Bounds.Right;
                    if (s.Bounds.Bottom > maxB) maxB = s.Bounds.Bottom;
                }
            }
            _panelCanvas.Width = Math.Ceiling(maxR);
            _panelCanvas.Height = Math.Ceiling(maxB);
        }

        // ============================================================================================
        // REAL MEASURED TELEMETRY BINDING & PANEL RENDERERS (ZERO FAKE DATA · ZERO MEMORY LEAKS)
        // ============================================================================================
        public void ApplyTelemetryData(
            TelemetrySnapshot snapshot,
            ForensicTransferQueryReport transferReport,
            ForensicHeatmapReport heatmapReport,
            ThreatVaultOverviewReport threatVaultReport)
        {
            if (snapshot != null) _latestSnapshot = snapshot;
            if (transferReport != null) _latestTransfers = transferReport;
            if (heatmapReport != null) _latestHeatmap = heatmapReport;
            if (threatVaultReport != null) _latestThreatVault = threatVaultReport;

            SyncActiveTierGating();
        }

        private void RenderAllVisiblePanels()
        {
            foreach (KeyValuePair<string, PanelRuntimeSlot> kv in _slots)
            {
                if (kv.Value != null && kv.Value.OuterCard.Visibility == Visibility.Visible)
                {
                    RenderSinglePanel(kv.Value);
                }
            }
        }

        public void ToggleDashboardWorldGlobeFullPage()
        {
            _lastWorldGlobeFullPageToggleTick = Environment.TickCount;
            _hasWorldGlobeFullPageToggleTick = true;
            _isWorldGlobeFullPage = !_isWorldGlobeFullPage;
            if (_dashboardWorldGlobe != null)
            {
                _dashboardWorldGlobe.IsFullPageExpanded = _isWorldGlobeFullPage;
            }

            if (!_isWorldGlobeFullPage)
            {
                if (_canvasScroll != null)
                {
                    _canvasScroll.HorizontalScrollBarVisibility = ScrollBarVisibility.Auto;
                    _canvasScroll.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
                }
                PanelRuntimeSlot wmSlot;
                if (_slots.TryGetValue(PanelWorldMap, out wmSlot) && wmSlot != null && wmSlot.OuterCard != null)
                {
                    Panel.SetZIndex(wmSlot.OuterCard, 20);
                }
            }
            SyncActiveTierGating();
        }

        private void ApplyFullPageGlobeOverrideIfActive(double stageW, double stageH)
        {
            if (!_isWorldGlobeFullPage) return;
            PanelRuntimeSlot wmSlot;
            if (!_slots.TryGetValue(PanelWorldMap, out wmSlot) || wmSlot == null || wmSlot.OuterCard == null) return;

            if (_canvasScroll != null)
            {
                _canvasScroll.HorizontalScrollBarVisibility = ScrollBarVisibility.Hidden;
                _canvasScroll.VerticalScrollBarVisibility = ScrollBarVisibility.Hidden;
            }

            foreach (KeyValuePair<string, PanelRuntimeSlot> kv in _slots)
            {
                if (kv.Value == null || kv.Value.OuterCard == null) continue;
                if (string.Equals(kv.Key, PanelWorldMap, StringComparison.OrdinalIgnoreCase))
                {
                    kv.Value.OuterCard.Visibility = Visibility.Visible;
                    kv.Value.OuterCard.Width = Math.Max(MinPanelWidthPx, Math.Floor(stageW));
                    kv.Value.OuterCard.Height = Math.Max(MinPanelHeightPx, Math.Floor(stageH));
                    Canvas.SetLeft(kv.Value.OuterCard, 0.0);
                    Canvas.SetTop(kv.Value.OuterCard, 0.0);
                    Panel.SetZIndex(kv.Value.OuterCard, 880);
                }
                else
                {
                    kv.Value.OuterCard.Visibility = Visibility.Collapsed;
                }
            }
            if (_panelCanvas != null)
            {
                _panelCanvas.Width = Math.Floor(stageW);
                _panelCanvas.Height = Math.Floor(stageH);
            }
        }

        private void RenderSinglePanel(PanelRuntimeSlot slot)
        {
            if (slot == null || slot.BodyHost == null) return;
            string id = slot.Def.Id;
            if (!string.Equals(id, PanelWorldMap, StringComparison.OrdinalIgnoreCase) ||
                _dashboardWorldGlobe == null ||
                !slot.BodyHost.Children.Contains(_dashboardWorldGlobe))
            {
                slot.BodyHost.Children.Clear();
            }

            DateTime startUtc;
            DateTime endUtc;
            string winLbl;
            GetActiveTimeWindowUtc(out startUtc, out endUtc, out winLbl);

            if (id == PanelKpiPulse) RenderKpiPulseBody(slot.BodyHost, startUtc, endUtc, winLbl);
            else if (id == PanelWorldMap) RenderMiniWorldMapBody(slot.BodyHost, startUtc, endUtc, slot.Bounds);
            else if (id == PanelProcessFlow) RenderMiniProcessFlowBody(slot.BodyHost, startUtc, endUtc, slot.Bounds);
            else if (id == PanelDataHeatmap) RenderMiniDataHeatmapBody(slot.BodyHost, startUtc, endUtc, slot.Bounds);
            else if (id == PanelThreatLedger) RenderTopThreatsBody(slot.BodyHost, startUtc, endUtc, slot.Bounds);
            else if (id == PanelDomainInfra) RenderDomainInfraBody(slot.BodyHost, startUtc, endUtc, slot.Bounds);
            else if (id == PanelSandboxPulse) RenderSandboxPulseBody(slot.BodyHost, slot.Bounds);
        }

        private bool IsTimestampInRange(string utcIso, DateTime startUtc, DateTime endUtc)
        {
            if (string.IsNullOrEmpty(utcIso)) return true;
            DateTime dt;
            if (DateTime.TryParse(utcIso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out dt))
            {
                DateTime u = dt.Kind == DateTimeKind.Utc ? dt : dt.ToUniversalTime();
                return u >= startUtc && u <= endUtc.AddMinutes(2);
            }
            return true;
        }

        private bool IsLiveActiveSocketInWindow(string utcIso, DateTime startUtc, DateTime endUtc)
        {
            if (_activePreset == "live" || endUtc >= DateTime.UtcNow.AddMinutes(-5))
            {
                return true;
            }
            return IsTimestampInRange(utcIso, startUtc, endUtc);
        }

        private bool IsBlockedEventRelevantToMode(FirewallEventRecord b, DateTime startUtc, DateTime endUtc)
        {
            if (b == null) return false;
            if (_activePreset == "live")
            {
                // In LIVE mode, display active unacknowledged blocks (or recent session blocks within last 24h)
                return !b.IsAcked || IsTimestampInRange(b.TimestampUtcIso, DateTime.UtcNow.AddHours(-24), endUtc);
            }
            return IsTimestampInRange(b.TimestampUtcIso, startUtc, endUtc);
        }

        private void RenderKpiPulseBody(Grid host, DateTime startUtc, DateTime endUtc, string winLbl)
        {
            int liveNow = 0;
            int blockedCount = 0;
            int loggedNonFvey = 0;
            long totalBytes = 0;
            HashSet<string> countries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool isLiveMode = (_activePreset == "live");

            if (_latestSnapshot != null)
            {
                if (_latestSnapshot.ActiveConnections != null)
                {
                    for (int i = 0; i < _latestSnapshot.ActiveConnections.Count; i++)
                    {
                        ConnectionRecord c = _latestSnapshot.ActiveConnections[i];
                        if (c == null) continue;
                        if (IsLiveActiveSocketInWindow(c.TimestampUtcIso, startUtc, endUtc))
                        {
                            liveNow++;
                            if (!string.IsNullOrEmpty(c.CountryCode) && c.CountryCode != "LAN" && c.CountryCode != "LO")
                                countries.Add(c.CountryCode);
                            if (CountryCatalog.IsMediumThreatNonFveyFlow(c.CountryCode, c.Domain, c.Verdict))
                                loggedNonFvey++;
                        }
                    }
                }
                if (_latestSnapshot.RecentBlockedEvents != null)
                {
                    for (int i = 0; i < _latestSnapshot.RecentBlockedEvents.Count; i++)
                    {
                        FirewallEventRecord b = _latestSnapshot.RecentBlockedEvents[i];
                        if (!IsBlockedEventRelevantToMode(b, startUtc, endUtc)) continue;
                        blockedCount += Math.Max(1, b.HitCount);
                        if (!string.IsNullOrEmpty(b.CountryCode) && b.CountryCode != "LAN" && b.CountryCode != "LO")
                            countries.Add(b.CountryCode);
                    }
                }
            }

            if (_latestTransfers != null && _latestTransfers.Records != null)
            {
                if (isLiveMode)
                {
                    // Match measured bytes for currently-active live connections (or active NIC total if higher)
                    totalBytes = SumLiveMatchedTransferBytes(out countries, countries);
                }
                else
                {
                    for (int i = 0; i < _latestTransfers.Records.Count; i++)
                    {
                        ForensicTransferRecord tr = _latestTransfers.Records[i];
                        if (tr == null) continue;
                        if (DoesTransferOverlapWindow(tr, startUtc, endUtc))
                        {
                            totalBytes += Math.Max(0L, tr.TotalBytes);
                            if (!string.IsNullOrEmpty(tr.CountryCode) && tr.CountryCode != "LAN" && tr.CountryCode != "LO")
                                countries.Add(tr.CountryCode);
                        }
                    }
                }
            }
            if (isLiveMode && totalBytes <= 0 && _latestSnapshot != null && _latestSnapshot.ActiveInterfaceTotalBytes > 0)
            {
                totalBytes = _latestSnapshot.ActiveInterfaceTotalBytes;
            }

            string dataValText = isLiveMode && _latestSnapshot != null && !string.IsNullOrEmpty(_latestSnapshot.DataRateRxText)
                ? (_latestSnapshot.DataRateRxText + " " + (_latestSnapshot.DataRateTxText ?? ""))
                : ForensicTransferStore.FormatByteSize(totalBytes);
            string dataSubText = isLiveMode
                ? ("Session: " + ForensicTransferStore.FormatByteSize(totalBytes))
                : winLbl;

            string engineMode = _latestSnapshot != null && !string.IsNullOrEmpty(_latestSnapshot.EngineMode)
                ? _latestSnapshot.EngineMode
                : "CONNECTING";
            bool lockActive = _latestSnapshot != null && _latestSnapshot.EmergencyLockdownActive;

            UniformGrid row = new UniformGrid { Rows = 1, Columns = 6 };
            row.Children.Add(MakeKpiTile(
                isLiveMode ? "LIVE CONNECTIONS" : "ACTIVE FLOWS",
                liveNow.ToString("N0", CultureInfo.InvariantCulture),
                winLbl,
                WidgetTheme.BrushEmerald,
                delegate { _navigateTarget("live"); }));
            row.Children.Add(MakeKpiTile(
                "BLOCKED HITS",
                blockedCount.ToString("N0", CultureInfo.InvariantCulture),
                isLiveMode ? "Active Containment" : "Firewall Enforcement",
                blockedCount > 0 ? WidgetTheme.BrushCrimsonBright : WidgetTheme.BrushEmerald,
                delegate { _navigateTarget("blocked"); }));
            row.Children.Add(MakeKpiTile(
                "NON-FVEY LOGS",
                loggedNonFvey.ToString("N0", CultureInfo.InvariantCulture),
                "Medium-Threat Watch",
                loggedNonFvey > 0 ? WidgetTheme.BrushAmberBright : WidgetTheme.BrushCyan,
                delegate { _navigateTarget("logging"); }));
            row.Children.Add(MakeKpiTile(
                isLiveMode ? "LIVE THROUGHPUT" : "DATA VOLUME",
                dataValText,
                dataSubText,
                WidgetTheme.BrushCyan,
                delegate { _navigateTarget(_getActiveTierLevel() >= 2 ? "forensics_tracker" : "live"); }));
            row.Children.Add(MakeKpiTile(
                "COUNTRIES",
                countries.Count.ToString("N0", CultureInfo.InvariantCulture),
                "Sovereign Jurisdictions",
                WidgetTheme.BrushCyan,
                delegate { _navigateTarget(_getActiveTierLevel() >= 2 ? "worldmap" : "policies"); }));
            row.Children.Add(MakeKpiTile(
                "ENGINE POSTURE",
                lockActive ? "LOCKDOWN" : engineMode,
                "CNSA 2.0 PQC Guard",
                lockActive ? WidgetTheme.BrushCrimsonBright : WidgetTheme.BrushEmerald,
                delegate { _navigateTarget("policies"); }));

            host.Children.Add(row);
        }

        private long SumLiveMatchedTransferBytes(out HashSet<string> countriesOut, HashSet<string> seedCountries)
        {
            countriesOut = seedCountries ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            long sum = 0;
            if (_latestTransfers == null || _latestTransfers.Records == null) return 0;

            HashSet<string> activeRemoteKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (_latestSnapshot != null && _latestSnapshot.ActiveConnections != null)
            {
                for (int i = 0; i < _latestSnapshot.ActiveConnections.Count; i++)
                {
                    ConnectionRecord c = _latestSnapshot.ActiveConnections[i];
                    if (c == null) continue;
                    if (!string.IsNullOrEmpty(c.RemoteIp)) activeRemoteKeys.Add(c.RemoteIp);
                    if (!string.IsNullOrEmpty(c.Domain) && c.Domain != "—") activeRemoteKeys.Add(c.Domain);
                }
            }

            for (int i = 0; i < _latestTransfers.Records.Count; i++)
            {
                ForensicTransferRecord tr = _latestTransfers.Records[i];
                if (tr == null) continue;
                bool matchesLive = (!string.IsNullOrEmpty(tr.RemoteIp) && activeRemoteKeys.Contains(tr.RemoteIp)) ||
                                   (!string.IsNullOrEmpty(tr.SiteOrDomain) && activeRemoteKeys.Contains(tr.SiteOrDomain));
                if (matchesLive)
                {
                    sum += Math.Max(0L, tr.TotalBytes);
                }
            }
            return sum;
        }

        private static bool DoesTransferOverlapWindow(ForensicTransferRecord tr, DateTime startUtc, DateTime endUtc)
        {
            if (tr == null) return false;
            DateTime firstUtc;
            DateTime lastUtc;
            bool okFirst = TryParseUtc(tr.FirstSeenUtcIso, out firstUtc);
            bool okLast = TryParseUtc(tr.LastSeenUtcIso, out lastUtc);
            if (!okFirst && !okLast) return true;
            if (!okFirst) firstUtc = lastUtc;
            if (!okLast) lastUtc = firstUtc;
            if (firstUtc > lastUtc)
            {
                DateTime t = firstUtc;
                firstUtc = lastUtc;
                lastUtc = t;
            }
            return lastUtc >= startUtc && firstUtc <= endUtc.AddMinutes(2);
        }

        private static bool TryParseUtc(string iso, out DateTime utc)
        {
            utc = DateTime.MinValue;
            if (string.IsNullOrEmpty(iso)) return false;
            DateTime dt;
            if (DateTime.TryParse(iso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out dt))
            {
                utc = dt.Kind == DateTimeKind.Utc ? dt : dt.ToUniversalTime();
                return true;
            }
            return false;
        }

        private Border MakeKpiTile(string caption, string val, string sub, Brush accent, Action onClick)
        {
            Border tile = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(8, 3, 8, 3),
                Margin = new Thickness(0, 0, 5, 0),
                Cursor = Cursors.Hand
            };
            tile.MouseEnter += delegate { tile.BorderBrush = accent; };
            tile.MouseLeave += delegate { tile.BorderBrush = WidgetTheme.BrushBorder; };
            WidgetTheme.WireSafeSingleClick(
                tile,
                delegate
                {
                    if (IsWithinFullPageGlobeExitCooldown() || _isWorldGlobeFullPage) return;
                    if (onClick != null) onClick();
                },
                false,
                true);

            StackPanel sp = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            sp.Children.Add(WidgetTheme.MakeSingleLineText(caption, 9.0, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono));
            TextBlock vTb = WidgetTheme.MakeSingleLineText(val, 15.6, FontWeights.ExtraBold, accent, WidgetTheme.FontMono);
            vTb.Margin = new Thickness(0, 1, 0, 0);
            sp.Children.Add(vTb);
            sp.Children.Add(WidgetTheme.MakeSingleLineText(sub, 9.2, FontWeights.Normal, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi));
            tile.Child = sp;
            return tile;
        }

        private IList<CachedCountryGeo> GetOrBuildWorldGeometries(double w, double h)
        {
            int pw = (int)Math.Round(w);
            int ph = (int)Math.Round(h);
            if (_cachedWorldCountries != null && _cachedWorldPixelW == pw && _cachedWorldPixelH == ph)
            {
                return _cachedWorldCountries;
            }

            List<CachedCountryGeo> built = new List<CachedCountryGeo>(_worldAtlas != null ? _worldAtlas.CountryCount : 0);
            if (_worldAtlas != null && _worldAtlas.CountryCount > 0)
            {
                IList<WorldCountryFeature> feats = _worldAtlas.Features;
                for (int f = 0; f < feats.Count; f++)
                {
                    WorldCountryFeature feat = feats[f];
                    if (feat == null || feat.RingsLonLat100 == null) continue;
                    StreamGeometry geo = new StreamGeometry();
                    using (StreamGeometryContext ctx = geo.Open())
                    {
                        for (int ri = 0; ri < feat.RingsLonLat100.Count; ri++)
                        {
                            short[] ring = feat.RingsLonLat100[ri];
                            if (ring == null || ring.Length < 6) continue;
                            double pLon = ring[0] / 100.0;
                            double pLat = ring[1] / 100.0;
                            ctx.BeginFigure(ProjectMiniWorld(pLon, pLat, pw, ph), true, true);
                            for (int vi = 2; vi + 1 < ring.Length; vi += 2)
                            {
                                double lon = ring[vi] / 100.0;
                                double lat = ring[vi + 1] / 100.0;
                                if (Math.Abs(lon - pLon) > 180.0)
                                    ctx.BeginFigure(ProjectMiniWorld(lon, lat, pw, ph), true, true);
                                else
                                    ctx.LineTo(ProjectMiniWorld(lon, lat, pw, ph), true, false);
                                pLon = lon;
                            }
                        }
                    }
                    geo.Freeze();
                    built.Add(new CachedCountryGeo { Iso2 = feat.Iso2, Geometry = geo });
                }
            }

            _cachedWorldPixelW = pw;
            _cachedWorldPixelH = ph;
            _cachedWorldCountries = built;
            return _cachedWorldCountries;
        }

        private void RenderMiniWorldMapBody(Grid host, DateTime startUtc, DateTime endUtc, Rect slotBounds)
        {
            if (_dashboardWorldGlobe == null)
            {
                _dashboardWorldGlobe = new InteractiveWorldGlobeControl(_worldAtlas, true);
                _dashboardWorldGlobe.OnToggleFullPageRequested = ToggleDashboardWorldGlobeFullPage;
                _dashboardWorldGlobe.OnNavigateToWorldHeatmapRequested = delegate
                {
                    _navigateTarget(_getActiveTierLevel() >= 2 ? "worldmap" : "live");
                };
            }
            _dashboardWorldGlobe.IsFullPageExpanded = _isWorldGlobeFullPage;

            if (!host.Children.Contains(_dashboardWorldGlobe))
            {
                host.Children.Clear();
                host.Children.Add(_dashboardWorldGlobe);
            }

            Dictionary<string, GlobeCountryMetric> countryMetrics = new Dictionary<string, GlobeCountryMetric>(StringComparer.OrdinalIgnoreCase);
            List<GlobeConnectionPoint> connPoints = new List<GlobeConnectionPoint>();
            Dictionary<string, int> perCellPinIdx = new Dictionary<string, int>(StringComparer.Ordinal);

            // Set true host computer WAN origin on the 3D globe (never hardcoded Washington, DC!)
            double hostLon, hostLat;
            string hostLbl;
            if (GeoIpCityDatabase.TryResolveHostOriginFromSnapshot(_latestSnapshot, out hostLon, out hostLat, out hostLbl))
            {
                _dashboardWorldGlobe.SetHostOrigin(true, hostLon, hostLat, hostLbl);
            }
            else if (_latestHeatmap != null && _latestHeatmap.HasHostOrigin)
            {
                _dashboardWorldGlobe.SetHostOrigin(true, _latestHeatmap.HostOriginLongitude, _latestHeatmap.HostOriginLatitude, _latestHeatmap.HostOriginLabel);
            }
            else
            {
                _dashboardWorldGlobe.SetHostOrigin(false, 0.0, 0.0, "");
            }

            // Optional lookup of measured bytes & city coordinates from real transfer/heatmap stores
            Dictionary<string, long> bytesByEndpoint = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            if (_latestTransfers != null && _latestTransfers.Records != null)
            {
                for (int i = 0; i < _latestTransfers.Records.Count; i++)
                {
                    ForensicTransferRecord tr = _latestTransfers.Records[i];
                    if (tr == null) continue;
                    if (_activePreset != "live" && !DoesTransferOverlapWindow(tr, startUtc, endUtc)) continue;
                    if (!string.IsNullOrEmpty(tr.RemoteIp))
                    {
                        long curB;
                        bytesByEndpoint.TryGetValue(tr.RemoteIp, out curB);
                        bytesByEndpoint[tr.RemoteIp] = curB + Math.Max(0L, tr.TotalBytes);
                    }
                    if (!string.IsNullOrEmpty(tr.SiteOrDomain) && tr.SiteOrDomain != "—")
                    {
                        long curD;
                        bytesByEndpoint.TryGetValue(tr.SiteOrDomain, out curD);
                        bytesByEndpoint[tr.SiteOrDomain] = curD + Math.Max(0L, tr.TotalBytes);
                    }
                }
            }

            Dictionary<string, HeatmapCityEndpointBucket> cityByToken = new Dictionary<string, HeatmapCityEndpointBucket>(StringComparer.OrdinalIgnoreCase);
            if (_latestHeatmap != null && _latestHeatmap.CityEndpoints != null)
            {
                for (int i = 0; i < _latestHeatmap.CityEndpoints.Count; i++)
                {
                    HeatmapCityEndpointBucket cb = _latestHeatmap.CityEndpoints[i];
                    if (cb == null || string.IsNullOrEmpty(cb.CountryCode)) continue;
                    if (!cityByToken.ContainsKey("CC:" + cb.CountryCode))
                        cityByToken["CC:" + cb.CountryCode] = cb;
                    if (!string.IsNullOrEmpty(cb.TopIpsSummary))
                    {
                        string[] toks = cb.TopIpsSummary.Split(new char[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries);
                        for (int t = 0; t < toks.Length; t++)
                        {
                            string clean = toks[t].Trim();
                            if (!string.IsNullOrEmpty(clean) && !cityByToken.ContainsKey(clean))
                                cityByToken[clean] = cb;
                        }
                    }
                }
            }

            HashSet<string> addedConnKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            if (_latestSnapshot != null)
            {
                if (_latestSnapshot.ActiveConnections != null)
                {
                    for (int i = 0; i < _latestSnapshot.ActiveConnections.Count; i++)
                    {
                        ConnectionRecord c = _latestSnapshot.ActiveConnections[i];
                        if (c == null || string.IsNullOrEmpty(c.CountryCode) || c.CountryCode == "LAN" || c.CountryCode == "LO") continue;
                        if (!IsLiveActiveSocketInWindow(c.TimestampUtcIso, startUtc, endUtc)) continue;

                        bool isLogged = CountryCatalog.IsMediumThreatNonFveyFlow(c.CountryCode, c.Domain, c.Verdict);
                        GlobeCountryMetric gm = GetOrAddDashboardCountryMetric(countryMetrics, c.CountryCode, c.CountryName);
                        if (isLogged) gm.LoggedCount++;
                        else gm.AllowedCount++;
                        gm.TotalCallouts++;

                        string dedupKey = string.Format(CultureInfo.InvariantCulture, "ALLOW|{0}|{1}|{2}|{3}",
                            c.RemoteIp ?? "", c.Domain ?? "", c.RemotePort, c.ProcessDisplay ?? "");
                        if (addedConnKeys.Add(dedupKey))
                        {
                            double lon, lat;
                            string cityLbl, regionLbl;
                            bool isCentroidFallback;
                            ResolveEndpointGlobeCoordinates(c.CountryCode, c.Domain, c.RemoteIp, cityByToken, perCellPinIdx, out lon, out lat, out cityLbl, out regionLbl, out isCentroidFallback);

                            long bVal = 0;
                            if (!string.IsNullOrEmpty(c.RemoteIp)) bytesByEndpoint.TryGetValue(c.RemoteIp, out bVal);
                            if (bVal <= 0 && !string.IsNullOrEmpty(c.Domain) && c.Domain != "—") bytesByEndpoint.TryGetValue(c.Domain, out bVal);

                            connPoints.Add(new GlobeConnectionPoint
                            {
                                Id = dedupKey,
                                Domain = c.Domain ?? "",
                                RemoteIp = c.RemoteIp ?? "",
                                RemotePort = c.RemotePort,
                                Protocol = string.IsNullOrEmpty(c.Protocol) ? "TCP" : c.Protocol,
                                Verdict = isLogged ? "LOGGED (NON-FVEY)" : "ALLOWED",
                                IsBlocked = false,
                                IsLogged = isLogged,
                                Pid = c.ProcessId,
                                ProcessName = c.ProcessDisplay ?? "",
                                ExecutablePath = c.ProcessPath ?? "",
                                CountryCode = c.CountryCode,
                                CountryName = !string.IsNullOrEmpty(c.CountryName) ? c.CountryName : gm.CountryName,
                                City = cityLbl,
                                Region = regionLbl,
                                Longitude = lon,
                                Latitude = lat,
                                IsCountryCentroidFallback = isCentroidFallback,
                                TotalBytes = bVal,
                                CalloutCount = 1,
                                TimestampDisplay = c.TimestampUtcIso ?? ""
                            });
                        }
                    }
                }

                if (_latestSnapshot.RecentBlockedEvents != null)
                {
                    for (int i = 0; i < _latestSnapshot.RecentBlockedEvents.Count; i++)
                    {
                        FirewallEventRecord b = _latestSnapshot.RecentBlockedEvents[i];
                        if (b == null || string.IsNullOrEmpty(b.CountryCode) || b.CountryCode == "LAN" || b.CountryCode == "LO") continue;
                        if (!IsBlockedEventRelevantToMode(b, startUtc, endUtc)) continue;

                        int hits = Math.Max(1, b.HitCount);
                        GlobeCountryMetric gm = GetOrAddDashboardCountryMetric(countryMetrics, b.CountryCode, b.CountryName);
                        gm.BlockedCount += hits;
                        gm.TotalCallouts += hits;

                        string dedupKey = string.Format(CultureInfo.InvariantCulture, "BLOCK|{0}|{1}|{2}|{3}",
                            b.RemoteIp ?? "", b.Domain ?? "", b.RemotePort, b.ProcessDisplay ?? "");
                        if (addedConnKeys.Add(dedupKey))
                        {
                            double lon, lat;
                            string cityLbl, regionLbl;
                            bool isCentroidFallback;
                            ResolveEndpointGlobeCoordinates(b.CountryCode, b.Domain, b.RemoteIp, cityByToken, perCellPinIdx, out lon, out lat, out cityLbl, out regionLbl, out isCentroidFallback);

                            connPoints.Add(new GlobeConnectionPoint
                            {
                                Id = dedupKey,
                                Domain = b.Domain ?? "",
                                RemoteIp = b.RemoteIp ?? "",
                                RemotePort = b.RemotePort,
                                Protocol = string.IsNullOrEmpty(b.Protocol) ? "TCP" : b.Protocol,
                                Verdict = "BLOCKED",
                                IsBlocked = true,
                                IsLogged = false,
                                Pid = b.ProcessId,
                                ProcessName = b.ProcessDisplay ?? "",
                                ExecutablePath = b.ProcessPath ?? "",
                                CountryCode = b.CountryCode,
                                CountryName = !string.IsNullOrEmpty(b.CountryName) ? b.CountryName : gm.CountryName,
                                City = cityLbl,
                                Region = regionLbl,
                                Longitude = lon,
                                Latitude = lat,
                                IsCountryCentroidFallback = isCentroidFallback,
                                TotalBytes = 0,
                                CalloutCount = hits,
                                TimestampDisplay = b.TimestampUtcIso ?? ""
                            });
                        }
                    }
                }
            }

            if (_activePreset != "live" && _latestHeatmap != null)
            {
                if (_latestHeatmap.Countries != null)
                {
                    for (int i = 0; i < _latestHeatmap.Countries.Count; i++)
                    {
                        HeatmapCountryBucket cb = _latestHeatmap.Countries[i];
                        if (cb == null || string.IsNullOrEmpty(cb.CountryCode) || cb.CountryCode == "LAN" || cb.CountryCode == "LO") continue;
                        GlobeCountryMetric gm = GetOrAddDashboardCountryMetric(countryMetrics, cb.CountryCode, cb.CountryName);
                        gm.SourceBucket = cb;
                        gm.TotalBytes = Math.Max(gm.TotalBytes, cb.TotalBytes);
                        gm.IsBlockedJurisdiction = gm.IsBlockedJurisdiction || cb.IsBlockedJurisdiction;
                        if (gm.TotalCallouts == 0 && cb.CalloutCount > 0)
                        {
                            gm.TotalCallouts = cb.CalloutCount;
                            if (cb.IsBlockedJurisdiction || cb.BlockedCount > 0) gm.BlockedCount = Math.Max(1, cb.BlockedCount);
                            else if (!cb.IsFveyOrUs) gm.LoggedCount = cb.CalloutCount;
                            else gm.AllowedCount = cb.CalloutCount;
                        }
                    }
                }
                if (_latestHeatmap.CityEndpoints != null)
                {
                    for (int i = 0; i < _latestHeatmap.CityEndpoints.Count; i++)
                    {
                        HeatmapCityEndpointBucket cityB = _latestHeatmap.CityEndpoints[i];
                        if (cityB == null || string.IsNullOrEmpty(cityB.CountryCode) || cityB.CountryCode == "LAN" || cityB.CountryCode == "LO") continue;
                        string leadIp = ExtractLeadSummaryToken(cityB.TopIpsSummary);
                        string leadDom = ExtractLeadSummaryToken(cityB.TopDomainsSummary);
                        string dedupKey = string.Format(CultureInfo.InvariantCulture, "HIST|{0}|{1}|{2}", cityB.CountryCode, cityB.City ?? "", leadIp ?? leadDom ?? i.ToString(CultureInfo.InvariantCulture));
                        if (!addedConnKeys.Add(dedupKey)) continue;

                        HeatmapActorRef topAct = (cityB.TopActorRefs != null && cityB.TopActorRefs.Count > 0) ? cityB.TopActorRefs[0] : null;
                        bool isLog = !cityB.IsBlockedJurisdiction && !CountryCatalog.IsTrustedUsOrFveyCountry(cityB.CountryCode);
                        connPoints.Add(new GlobeConnectionPoint
                        {
                            Id = dedupKey,
                            Domain = leadDom,
                            RemoteIp = leadIp,
                            RemotePort = 0,
                            Protocol = "IP",
                            Verdict = cityB.IsBlockedJurisdiction ? "BLOCKED" : (isLog ? "LOGGED" : "ALLOWED"),
                            IsBlocked = cityB.IsBlockedJurisdiction,
                            IsLogged = isLog,
                            Pid = topAct != null ? topAct.SamplePid : 0,
                            ProcessName = topAct != null ? topAct.DisplayName : "",
                            ExecutablePath = topAct != null ? topAct.ExecutablePath : "",
                            CountryCode = cityB.CountryCode,
                            CountryName = cityB.CountryName ?? cityB.CountryCode,
                            City = cityB.City ?? "",
                            Region = cityB.Region ?? "",
                            Longitude = cityB.Longitude,
                            Latitude = cityB.Latitude,
                            TotalBytes = cityB.TotalBytes,
                            CalloutCount = cityB.CalloutCount
                        });
                    }
                }
            }

            int allowedCcCount = 0;
            int loggedCcCount = 0;
            int blockedCcCount = 0;
            double maxIntensity = 1.0;
            foreach (KeyValuePair<string, GlobeCountryMetric> kv in countryMetrics)
            {
                GlobeCountryMetric m = kv.Value;
                if (m.AllowedCount > 0) allowedCcCount++;
                if (m.LoggedCount > 0) loggedCcCount++;
                if (m.BlockedCount > 0 || m.IsBlockedJurisdiction) blockedCcCount++;
                if (m.TotalCallouts > maxIntensity) maxIntensity = m.TotalCallouts;
            }

            _dashboardWorldGlobe.SetGlobeData(countryMetrics, connPoints, false, maxIntensity);
        }

        private GlobeCountryMetric GetOrAddDashboardCountryMetric(
            Dictionary<string, GlobeCountryMetric> map,
            string iso2,
            string fallbackName)
        {
            string cc = (iso2 ?? "").Trim().ToUpperInvariant();
            GlobeCountryMetric gm;
            if (!map.TryGetValue(cc, out gm))
            {
                WorldCountryFeature wf;
                string resolvedName = !string.IsNullOrEmpty(fallbackName)
                    ? fallbackName
                    : ((_worldAtlas != null && _worldAtlas.TryGetFeature(cc, out wf) && wf != null && !string.IsNullOrEmpty(wf.Name)) ? wf.Name : cc);
                gm = new GlobeCountryMetric
                {
                    Iso2 = cc,
                    CountryName = resolvedName
                };
                map[cc] = gm;
            }
            return gm;
        }

        public void OnDomainInfrastructureCacheUpdated()
        {
            if (_dashboardWorldGlobe != null && IsVisible)
            {
                _dashboardWorldGlobe.RefreshInfrastructureLabels();
            }
        }

        private void ResolveEndpointGlobeCoordinates(
            string iso2,
            string domain,
            string remoteIp,
            Dictionary<string, HeatmapCityEndpointBucket> cityByToken,
            Dictionary<string, int> perCellPinIdx,
            out double lon,
            out double lat,
            out string cityName,
            out string regionName,
            out bool isCentroidFallback)
        {
            cityName = "";
            regionName = "";
            isCentroidFallback = false;
            GeoCityLookupResult directGeo;
            string fallbackCs;
            bool hasDirectGeo = DomainInfrastructureResolver.TryResolveEndpointGeoCity(domain, remoteIp, out directGeo, out fallbackCs);
            HeatmapCityEndpointBucket cb = null;

            if (hasDirectGeo &&
                (Math.Abs(directGeo.Longitude) > 0.01 || Math.Abs(directGeo.Latitude) > 0.01) &&
                (string.IsNullOrEmpty(iso2) || string.IsNullOrEmpty(directGeo.CountryCode) ||
                 string.Equals(iso2, directGeo.CountryCode, StringComparison.OrdinalIgnoreCase)))
            {
                lon = directGeo.Longitude;
                lat = directGeo.Latitude;
                cityName = directGeo.City ?? "";
                regionName = directGeo.Region ?? "";
            }
            else if (!string.IsNullOrEmpty(remoteIp) && cityByToken.TryGetValue(remoteIp, out cb) && cb != null &&
                     (Math.Abs(cb.Longitude) > 0.01 || Math.Abs(cb.Latitude) > 0.01))
            {
                lon = cb.Longitude;
                lat = cb.Latitude;
                cityName = cb.City ?? "";
                regionName = cb.Region ?? "";
            }
            else
            {
                // Country-centroid fallback ONLY when no City/State coordinate could be verified yet.
                // Never attach a coastal City/State label to a country-centroid pin (RefreshInfrastructureLabels snaps it once DNS/RDAP resolves).
                isCentroidFallback = true;
                WorldCountryFeature cf;
                if (_worldAtlas != null && _worldAtlas.TryGetFeature(iso2, out cf) && cf != null)
                {
                    lon = cf.LabelLon;
                    lat = cf.LabelLat;
                }
                else
                {
                    lon = 0.0;
                    lat = 20.0;
                }
            }

            // Micro-offset ONLY pins sharing the exact same 0.04-deg (~2.5-mile) datacenter coordinate cell (capped at <= 0.07 deg / ~4.5 miles)
            // so pins NEVER drift outside their real city or state across the 3D globe!
            int cellX = (int)Math.Round(lon * 25.0);
            int cellY = (int)Math.Round(lat * 25.0);
            string cellKey = string.Format(CultureInfo.InvariantCulture, "{0}:{1}", cellX, cellY);
            int idx;
            perCellPinIdx.TryGetValue(cellKey, out idx);
            perCellPinIdx[cellKey] = idx + 1;
            if (idx > 0)
            {
                double angle = idx * 2.39996; // golden angle radians
                double radDeg = Math.Min(0.07, 0.024 * Math.Sqrt(idx));
                lon = WidgetTheme.ClampSafe(lon + Math.Cos(angle) * radDeg, -179.5, 179.5);
                lat = WidgetTheme.ClampSafe(lat + Math.Sin(angle) * (radDeg * 0.78), -78.0, 79.0);
            }
        }

        private static string ExtractLeadSummaryToken(string summary)
        {
            if (string.IsNullOrWhiteSpace(summary)) return "";
            int comma = summary.IndexOf(',');
            string first = (comma >= 0 ? summary.Substring(0, comma) : summary).Trim();
            int paren = first.IndexOf('(');
            if (paren > 0) first = first.Substring(0, paren).Trim();
            return first == "—" ? "" : first;
        }

        private static Point ProjectMiniWorld(double lonDeg, double latDeg, double canvasW, double canvasH)
        {
            double lonC = Math.Max(-180.0, Math.Min(180.0, lonDeg));
            double latC = Math.Max(-58.0, Math.Min(83.0, latDeg));
            double lam = lonC * (Math.PI / 180.0);
            double phi = latC * (Math.PI / 180.0);
            double phi2 = phi * phi;
            double phi4 = phi2 * phi2;
            double l = 0.870700 - 0.131979 * phi2 - 0.013791 * phi4 + 0.003971 * phi4 * phi2 - 0.001529 * phi4 * phi4;
            double d = phi * (1.007226 + 0.015085 * phi2 - 0.044475 * phi4 + 0.028874 * phi4 * phi2 - 0.005916 * phi4 * phi4);
            double nx = lam * l;
            double ny = -d;

            const double minNx = -2.7354;
            const double spanX = 5.4708;
            const double minNy = -1.390;
            const double spanY = 2.360;

            double availW = Math.Max(40.0, canvasW - 8.0);
            double availH = Math.Max(40.0, canvasH - 8.0);
            double scale = Math.Min(availW / spanX, availH / spanY);
            double offX = 4.0 + (availW - (spanX * scale)) * 0.5;
            double offY = 3.0 + (availH - (spanY * scale)) * 0.5;
            return new Point(offX + (nx - minNx) * scale, offY + (ny - minNy) * scale);
        }

        private List<ConnectionHeatEntry> BuildActiveOrTimeframeConnections(DateTime startUtc, DateTime endUtc, bool includeBlocked)
        {
            List<ConnectionHeatEntry> list = new List<ConnectionHeatEntry>();
            Dictionary<string, ConnectionHeatEntry> byKey = new Dictionary<string, ConnectionHeatEntry>(StringComparer.OrdinalIgnoreCase);

            // Index measured transfer byte volumes by (ProcessName|RemoteIp) and (RemoteIp / Domain)
            Dictionary<string, ForensicTransferRecord> trByExact = new Dictionary<string, ForensicTransferRecord>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, ForensicTransferRecord> trByTarget = new Dictionary<string, ForensicTransferRecord>(StringComparer.OrdinalIgnoreCase);

            if (_latestTransfers != null && _latestTransfers.Records != null)
            {
                for (int i = 0; i < _latestTransfers.Records.Count; i++)
                {
                    ForensicTransferRecord tr = _latestTransfers.Records[i];
                    if (tr == null) continue;
                    if (_activePreset != "live" && !DoesTransferOverlapWindow(tr, startUtc, endUtc)) continue;

                    string proc = !string.IsNullOrEmpty(tr.ProcessName) ? tr.ProcessName : "System";
                    string tgt = !string.IsNullOrEmpty(tr.SiteOrDomain) && tr.SiteOrDomain != "—" ? tr.SiteOrDomain : (tr.RemoteIp ?? "");
                    if (!string.IsNullOrEmpty(tr.RemoteIp))
                    {
                        trByExact[proc + "|" + tr.RemoteIp] = tr;
                        trByTarget[tr.RemoteIp] = tr;
                    }
                    if (!string.IsNullOrEmpty(tgt))
                    {
                        trByExact[proc + "|" + tgt] = tr;
                        trByTarget[tgt] = tr;
                    }

                    // For non-LIVE historical timeframes, seed directly from measured ForensicTransferRecords in that timeframe!
                    if (_activePreset != "live" && !string.IsNullOrEmpty(tgt))
                    {
                        string k = proc + "|" + tgt;
                        ConnectionHeatEntry existing;
                        if (!byKey.TryGetValue(k, out existing))
                        {
                            bool nonFvey = !string.IsNullOrEmpty(tr.CountryCode) &&
                                           tr.CountryCode != "LAN" &&
                                           tr.CountryCode != "LO" &&
                                           !CountryCatalog.IsTrustedUsOrFveyCountry(tr.CountryCode);
                            existing = new ConnectionHeatEntry
                            {
                                ProcessOrService = proc,
                                EndpointLabel = tgt,
                                CountryCode = string.IsNullOrEmpty(tr.CountryCode) ? "—" : tr.CountryCode,
                                ProtocolService = string.IsNullOrEmpty(tr.PortAndService) ? (tr.Protocol ?? "TCP/IP") : tr.PortAndService,
                                TotalBytes = Math.Max(0L, tr.TotalBytes),
                                BytesSent = Math.Max(0L, tr.BytesSent),
                                BytesReceived = Math.Max(0L, tr.BytesReceived),
                                FlowCount = 1,
                                IsBlocked = false,
                                IsNonFvey = nonFvey
                            };
                            byKey[k] = existing;
                            list.Add(existing);
                        }
                        else
                        {
                            existing.TotalBytes += Math.Max(0L, tr.TotalBytes);
                            existing.BytesSent += Math.Max(0L, tr.BytesSent);
                            existing.BytesReceived += Math.Max(0L, tr.BytesReceived);
                            existing.FlowCount++;
                        }
                    }
                }
            }

            if (_latestSnapshot != null && _latestSnapshot.ActiveConnections != null)
            {
                for (int i = 0; i < _latestSnapshot.ActiveConnections.Count; i++)
                {
                    ConnectionRecord c = _latestSnapshot.ActiveConnections[i];
                    if (c == null || !IsLiveActiveSocketInWindow(c.TimestampUtcIso, startUtc, endUtc)) continue;

                    string proc = !string.IsNullOrEmpty(c.ProcessDisplay) ? c.ProcessDisplay : "System";
                    string dst = (!string.IsNullOrEmpty(c.Domain) && c.Domain != "—")
                        ? c.Domain
                        : (!string.IsNullOrEmpty(c.RemoteIp) ? (c.RemoteIp + (c.RemotePort > 0 ? (":" + c.RemotePort) : "")) : c.DestinationEndpoint);
                    if (string.IsNullOrEmpty(dst)) continue;

                    string k = proc + "|" + dst;
                    ConnectionHeatEntry entry;
                    if (!byKey.TryGetValue(k, out entry))
                    {
                        ForensicTransferRecord matchedTr = null;
                        string cleanProc = proc.Split(' ')[0];
                        if (!string.IsNullOrEmpty(c.RemoteIp)) trByExact.TryGetValue(cleanProc + "|" + c.RemoteIp, out matchedTr);
                        if (matchedTr == null && !string.IsNullOrEmpty(c.Domain)) trByExact.TryGetValue(cleanProc + "|" + c.Domain, out matchedTr);
                        if (matchedTr == null && !string.IsNullOrEmpty(c.RemoteIp)) trByTarget.TryGetValue(c.RemoteIp, out matchedTr);
                        if (matchedTr == null && !string.IsNullOrEmpty(c.Domain)) trByTarget.TryGetValue(c.Domain, out matchedTr);

                        entry = new ConnectionHeatEntry
                        {
                            ProcessOrService = proc,
                            EndpointLabel = dst,
                            CountryCode = string.IsNullOrEmpty(c.CountryCode) ? "—" : c.CountryCode,
                            ProtocolService = !string.IsNullOrEmpty(c.ServiceLabel) ? c.ServiceLabel : (c.Protocol ?? "TCP"),
                            TotalBytes = matchedTr != null ? Math.Max(0L, matchedTr.TotalBytes) : 0L,
                            BytesSent = matchedTr != null ? Math.Max(0L, matchedTr.BytesSent) : 0L,
                            BytesReceived = matchedTr != null ? Math.Max(0L, matchedTr.BytesReceived) : 0L,
                            FlowCount = 1,
                            IsBlocked = false,
                            IsNonFvey = CountryCatalog.IsMediumThreatNonFveyFlow(c.CountryCode, c.Domain, c.Verdict)
                        };
                        byKey[k] = entry;
                        list.Add(entry);
                    }
                    else
                    {
                        entry.FlowCount++;
                    }
                }
            }

            if (includeBlocked && _latestSnapshot != null && _latestSnapshot.RecentBlockedEvents != null)
            {
                for (int i = 0; i < _latestSnapshot.RecentBlockedEvents.Count; i++)
                {
                    FirewallEventRecord b = _latestSnapshot.RecentBlockedEvents[i];
                    if (!IsBlockedEventRelevantToMode(b, startUtc, endUtc)) continue;

                    string proc = !string.IsNullOrEmpty(b.ProcessDisplay) ? b.ProcessDisplay : "System / FW";
                    string dst = (!string.IsNullOrEmpty(b.Domain) && b.Domain != "—") ? b.Domain : b.RemoteIp;
                    if (string.IsNullOrEmpty(dst)) continue;

                    string k = "BLK|" + proc + "|" + dst;
                    if (!byKey.ContainsKey(k))
                    {
                        ConnectionHeatEntry blkEntry = new ConnectionHeatEntry
                        {
                            ProcessOrService = proc,
                            EndpointLabel = dst,
                            CountryCode = string.IsNullOrEmpty(b.CountryCode) ? "—" : b.CountryCode,
                            ProtocolService = b.Protocol ?? "BLOCKED",
                            TotalBytes = 0L,
                            FlowCount = Math.Max(1, b.HitCount),
                            IsBlocked = true,
                            IsNonFvey = true
                        };
                        byKey[k] = blkEntry;
                        list.Add(blkEntry);
                    }
                }
            }

            list.Sort(delegate(ConnectionHeatEntry a, ConnectionHeatEntry b)
            {
                if (a.IsBlocked != b.IsBlocked) return a.IsBlocked ? -1 : 1;
                int byteCmp = b.TotalBytes.CompareTo(a.TotalBytes);
                if (byteCmp != 0) return byteCmp;
                if (a.IsNonFvey != b.IsNonFvey) return a.IsNonFvey ? -1 : 1;
                return b.FlowCount.CompareTo(a.FlowCount);
            });
            return list;
        }

        private void RenderMiniProcessFlowBody(Grid host, DateTime startUtc, DateTime endUtc, Rect slotBounds)
        {
            double w = Math.Max(190.0, slotBounds.Width - 16.0);
            double h = Math.Max(115.0, slotBounds.Height - 40.0);

            Canvas flow = new Canvas
            {
                Width = w,
                Height = h,
                Background = BrushStageCanvasBg,
                ClipToBounds = true
            };

            List<ConnectionHeatEntry> entries = BuildActiveOrTimeframeConnections(startUtc, endUtc, true);
            if (entries.Count == 0)
            {
                TextBlock empty = WidgetTheme.MakeSingleLineText(
                    "No process or service flows recorded in timeframe — click to open Process Forensics Map",
                    11.0,
                    FontWeights.SemiBold,
                    WidgetTheme.BrushTextSecondary,
                    WidgetTheme.FontUi);
                Canvas.SetLeft(empty, 14);
                Canvas.SetTop(empty, (h * 0.5) - 10);
                flow.Children.Add(empty);
                host.Children.Add(flow);
                return;
            }

            // Dynamically scale visible flow rows & auto-size mini-card height to fit data without clipping,
            // with ordered top-to-bottom exit ports and clean progressive cascade!
            int maxRows = ClampInt((int)Math.Floor((h - 12.0) / 40.0), 3, 8);
            int count = Math.Min(maxRows, entries.Count);
            double rowStep = (h - 12.0) / count;

            Rect hostRect = new Rect(10, Math.Max(10, (h * 0.5) - 27), Math.Min(134.0, w * 0.21), 54);
            hostRect = DrawMiniFlowNode(
                flow,
                hostRect,
                "HOST ENDPOINT",
                _activePreset == "live" ? "● LIVE FLOWS" : _activePreset.ToUpperInvariant(),
                WidgetTheme.BrushAmberBright,
                BrushFlowHostBg,
                Math.Max(46.0, h * 0.42));

            double midX = Math.Round(w * 0.280);
            double midW = Math.Round(Math.Min(195.0, w * 0.30));
            double rightBaseX = Math.Round(w * 0.635);
            double cascadeStep = count >= 2 && count <= 5 ? Math.Min(12.0, Math.Max(4.0, (w - rightBaseX - 118.0) / Math.Max(1, count))) : 0.0;
            double rightW = Math.Round(Math.Max(110.0, w - rightBaseX - ((count - 1) * cascadeStep) - 10.0));
            double maxCardH = Math.Max(32.0, rowStep - 5.0);

            for (int i = 0; i < count; i++)
            {
                ConnectionHeatEntry item = entries[i];
                double cy = 6.0 + (i * rowStep);
                Rect procSeed = new Rect(midX, cy, midW, Math.Min(38.0, maxCardH));
                Rect dstSeed = new Rect(Math.Round(rightBaseX + (i * cascadeStep)), cy, rightW, Math.Min(38.0, maxCardH));

                Brush procBr = item.ProcessOrService.IndexOf("svchost", StringComparison.OrdinalIgnoreCase) >= 0 ||
                               item.ProcessOrService.IndexOf("[", StringComparison.Ordinal) >= 0
                    ? WidgetTheme.BrushAmberBright
                    : WidgetTheme.BrushCyan;

                Brush dstBr = item.IsBlocked
                    ? WidgetTheme.BrushCrimsonBright
                    : (item.IsNonFvey ? WidgetTheme.BrushAmberBright : WidgetTheme.BrushEmerald);
                Brush dstBg = item.IsBlocked
                    ? BrushFlowBlockBg
                    : (item.IsNonFvey ? BrushFlowWarnBg : BrushFlowAllowBg);

                string procSub = item.TotalBytes > 0
                    ? (ForensicTransferStore.FormatByteSize(item.TotalBytes) + " · " + item.ProtocolService)
                    : (item.IsBlocked ? ("BLOCKED · " + item.FlowCount + "x") : item.ProtocolService);
                string dstTitle = item.EndpointLabel;
                string dstSub = item.IsBlocked ? "⛔ BLOCKED" : (item.IsNonFvey ? "⚠ NON-FVEY LOG" : "✓ ALLOWED");

                Rect procR = DrawMiniFlowNode(flow, procSeed, item.ProcessOrService, procSub, procBr, BrushFlowProcBg, maxCardH, null);
                Rect dstR = DrawMiniFlowNode(flow, dstSeed, dstTitle, dstSub, dstBr, dstBg, maxCardH, item.CountryCode);

                // Monotonically ordered top-to-bottom exit port on HOST ENDPOINT so fan-out wires never cross!
                double portFrac = count <= 1 ? 0.5 : (0.20 + (0.60 * i / (count - 1)));
                double hostExitY = hostRect.Top + (hostRect.Height * portFrac);

                DrawMiniBezier(flow, new Point(hostRect.Right, hostExitY), new Point(procR.Left, procR.Top + (procR.Height * 0.5)), procBr);
                DrawMiniBezier(flow, new Point(procR.Right, procR.Top + (procR.Height * 0.5)), new Point(dstR.Left, dstR.Top + (dstR.Height * 0.5)), dstBr);
            }

            host.Children.Add(flow);
        }

        private static int ClampInt(int val, int min, int max)
        {
            if (val < min) return min;
            if (val > max) return max;
            return val;
        }

        private static Rect DrawMiniFlowNode(Canvas c, Rect r, string title, string badge, Brush border, Brush bg, double maxAllowedH, string countryIso2Optional = null)
        {
            Border b = new Border
            {
                Width = r.Width,
                Background = bg,
                BorderBrush = border,
                BorderThickness = new Thickness(1.2),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(6, 2.5, 6, 3.0),
                IsHitTestVisible = false
            };
            StackPanel sp = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            sp.Children.Add(WidgetTheme.MakeSingleLineText(title, 10.0, FontWeights.Bold, WidgetTheme.BrushSoftWhite, WidgetTheme.FontMono));
            string normIso = CountryFlagDrawingRenderer.NormalizeIso2ForFlag(countryIso2Optional);
            if (!string.IsNullOrEmpty(normIso))
            {
                StackPanel cRow = CountryFlagDrawingRenderer.CreateCountryBadgeRow(
                    normIso,
                    null,
                    18,
                    12,
                    8.8,
                    FontWeights.Bold,
                    border,
                    WidgetTheme.FontUi,
                    "Country: ");
                cRow.Margin = new Thickness(0, 1, 0, 0);
                sp.Children.Add(cRow);
            }
            else if (maxAllowedH >= 31.0 && !string.IsNullOrEmpty(badge))
            {
                sp.Children.Add(WidgetTheme.MakeSingleLineText(badge, 8.6, FontWeights.SemiBold, border, WidgetTheme.FontMono));
            }
            b.Child = sp;
            b.Measure(new Size(r.Width, double.PositiveInfinity));
            double capH = !string.IsNullOrEmpty(normIso) ? Math.Max(38.0, maxAllowedH + 6.0) : Math.Max(26.0, maxAllowedH);
            double measuredH = Math.Ceiling(WidgetTheme.ClampSafe(b.DesiredSize.Height, 24.0, capH));
            b.Height = measuredH;
            Canvas.SetLeft(b, r.Left);
            Canvas.SetTop(b, r.Top);
            Panel.SetZIndex(b, 10);
            c.Children.Add(b);
            return new Rect(r.Left, r.Top, r.Width, measuredH);
        }

        private static void DrawMiniBezier(Canvas c, Point a, Point b, Brush stroke)
        {
            double ctrl = Math.Max(16.0, Math.Abs(b.X - a.X) * 0.42);
            PathFigure pf = new PathFigure { StartPoint = a, IsClosed = false };
            pf.Segments.Add(new BezierSegment(new Point(a.X + ctrl, a.Y), new Point(b.X - ctrl, b.Y), b, true));
            PathGeometry pg = new PathGeometry();
            pg.Figures.Add(pf);
            pg.Freeze();
            c.Children.Add(new Path { Data = pg, Stroke = stroke, StrokeThickness = 1.55, Opacity = 0.90, IsHitTestVisible = false });
        }

        /// <summary>
        /// Adaptive Connection &amp; Data Usage Heatmap:
        /// - In LIVE mode: renders a live Per-Connection Thermal Heatmap where every active connection gets
        ///   its own heat-intensity cell colored by measured byte volume &amp; risk posture.
        /// - In 24h / 48h / 72h / 1w / 1m / Custom Date Range: renders BOTH timeframe interval thermal slices
        ///   (distributing session bytes across [FirstSeen..LastSeen] + DailyBuckets) AND top connection heat bars
        ///   for that timeframe!
        /// </summary>
        private void RenderMiniDataHeatmapBody(Grid host, DateTime startUtc, DateTime endUtc, Rect slotBounds)
        {
            if (_activePreset == "live")
            {
                RenderLivePerConnectionHeatmap(host, startUtc, endUtc, slotBounds);
            }
            else
            {
                RenderHistoricalTimeframeHeatmap(host, startUtc, endUtc, slotBounds);
            }
        }

        private void RenderLivePerConnectionHeatmap(Grid host, DateTime startUtc, DateTime endUtc, Rect slotBounds)
        {
            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            List<ConnectionHeatEntry> conns = BuildActiveOrTimeframeConnections(startUtc, endUtc, false);
            if (conns.Count == 0)
            {
                host.Children.Add(WidgetTheme.MakeSingleLineText(
                    "0 active live connections right now — waiting for live socket activity.",
                    10.8,
                    FontWeights.SemiBold,
                    WidgetTheme.BrushTextSecondary,
                    WidgetTheme.FontUi));
                return;
            }

            long maxBytes = 0;
            long sumBytes = 0;
            for (int i = 0; i < conns.Count; i++)
            {
                if (conns[i].TotalBytes > maxBytes) maxBytes = conns[i].TotalBytes;
                sumBytes += conns[i].TotalBytes;
            }

            TextBlock hdr = WidgetTheme.MakeSingleLineText(
                string.Format(
                    CultureInfo.InvariantCulture,
                    "● LIVE PER-CONNECTION HEATMAP · {0} Active Connection{1}{2}",
                    conns.Count,
                    conns.Count == 1 ? "" : "s",
                    sumBytes > 0 ? (" · " + ForensicTransferStore.FormatByteSize(sumBytes) + " Measured") : ""),
                9.9,
                FontWeights.Bold,
                WidgetTheme.BrushAmberBright,
                WidgetTheme.FontMono);
            hdr.Margin = new Thickness(0, 0, 0, 4);
            SetRow(hdr, 0);
            root.Children.Add(hdr);

            double availW = Math.Max(200.0, slotBounds.Width - 18.0);
            double availH = Math.Max(90.0, slotBounds.Height - 56.0);
            int cols = availW >= 540 ? 4 : (availW >= 340 ? 3 : 2);
            int rows = ClampInt((int)Math.Floor(availH / 44.0), 2, 4);
            int maxTiles = Math.Min(conns.Count, cols * rows);
            int effRows = Math.Max(1, (int)Math.Ceiling(maxTiles / (double)cols));

            UniformGrid grid = new UniformGrid { Columns = cols, Rows = effRows };
            for (int i = 0; i < maxTiles; i++)
            {
                ConnectionHeatEntry ce = conns[i];
                double intensity;
                if (maxBytes > 0 && ce.TotalBytes > 0)
                {
                    // Log-scaled ratio so mid-sized connections show distinct thermal warmth beside multi-hundred-MB transfers
                    intensity = Math.Log10(1.0 + ce.TotalBytes) / Math.Log10(1.0 + maxBytes);
                }
                else
                {
                    intensity = ce.IsNonFvey ? 0.78 : Math.Max(0.22, 1.0 - (i * 0.11));
                }

                Brush fill;
                Brush border;
                ResolveThermalBrushes(intensity, ce.IsNonFvey || ce.IsBlocked, out fill, out border);

                Border tile = new Border
                {
                    Background = fill,
                    BorderBrush = border,
                    BorderThickness = new Thickness(1.1),
                    CornerRadius = new CornerRadius(4),
                    Margin = new Thickness(2),
                    Padding = new Thickness(6, 3, 6, 3),
                    IsHitTestVisible = false
                };

                Grid tg = new Grid();
                tg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                tg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

                Grid topLine = new Grid();
                topLine.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                topLine.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                TextBlock procTb = WidgetTheme.MakeSingleLineText(ce.ProcessOrService, 9.5, FontWeights.Bold, WidgetTheme.BrushSoftWhite, WidgetTheme.FontMono);
                SetColumn(procTb, 0);
                topLine.Children.Add(procTb);

                string metricText = ce.TotalBytes > 0
                    ? ForensicTransferStore.FormatByteSize(ce.TotalBytes)
                    : ce.ProtocolService;
                TextBlock byteTb = WidgetTheme.MakeSingleLineText(metricText, 9.4, FontWeights.ExtraBold, border, WidgetTheme.FontMono);
                byteTb.Margin = new Thickness(5, 0, 0, 0);
                SetColumn(byteTb, 1);
                topLine.Children.Add(byteTb);
                SetRow(topLine, 0);
                tg.Children.Add(topLine);

                StackPanel dstRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 2, 0, 0) };
                string normTileCc = CountryFlagDrawingRenderer.NormalizeIso2ForFlag(ce.CountryCode);
                if (!string.IsNullOrEmpty(normTileCc))
                {
                    FrameworkElement tileFlag = CountryFlagDrawingRenderer.CreateFlagElement(normTileCc, 17, 11);
                    tileFlag.Margin = new Thickness(0, 0, 5, 0);
                    dstRow.Children.Add(tileFlag);
                }
                string tileFullCountry = CountryCatalog.GetCleanFullCountryName(ce.CountryCode, null);
                TextBlock dstTb = WidgetTheme.MakeSingleLineText(
                    !string.IsNullOrEmpty(normTileCc)
                        ? (tileFullCountry + " · " + ce.EndpointLabel)
                        : (ce.EndpointLabel + " [" + ce.CountryCode + "]"),
                    8.9,
                    FontWeights.SemiBold,
                    WidgetTheme.BrushTextPrimary,
                    WidgetTheme.FontUi);
                dstRow.Children.Add(dstTb);
                SetRow(dstRow, 1);
                tg.Children.Add(dstRow);

                tile.Child = tg;
                grid.Children.Add(tile);
            }

            SetRow(grid, 1);
            root.Children.Add(grid);
            host.Children.Add(root);
        }

        private void RenderHistoricalTimeframeHeatmap(Grid host, DateTime startUtc, DateTime endUtc, Rect slotBounds)
        {
            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1.05, GridUnitType.Star) });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(0.95, GridUnitType.Star) });

            double totalDays = Math.Max(0.05, (endUtc - startUtc).TotalDays);
            int bucketCount = _activePreset == "7d" ? 7
                : (_activePreset == "30d" ? 10
                : (_activePreset == "custom" ? ClampInt((int)Math.Round(totalDays), 4, 14) : 12));

            long[] bucketBytes = new long[bucketCount];
            int[] bucketFlows = new int[bucketCount];
            double totalSec = Math.Max(60.0, (endUtc - startUtc).TotalSeconds);
            double sliceSec = totalSec / bucketCount;
            long sumBytes = 0;

            if (_latestTransfers != null && _latestTransfers.Records != null)
            {
                for (int i = 0; i < _latestTransfers.Records.Count; i++)
                {
                    ForensicTransferRecord tr = _latestTransfers.Records[i];
                    if (tr == null || tr.TotalBytes <= 0) continue;

                    DateTime firstU;
                    DateTime lastU;
                    bool okF = TryParseUtc(tr.FirstSeenUtcIso, out firstU);
                    bool okL = TryParseUtc(tr.LastSeenUtcIso, out lastU);
                    if (!okF && !okL) continue;
                    if (!okF) firstU = lastU;
                    if (!okL) lastU = firstU;
                    if (firstU > lastU) { DateTime tmp = firstU; firstU = lastU; lastU = tmp; }
                    if (lastU < startUtc || firstU > endUtc) continue;

                    sumBytes += tr.TotalBytes;

                    // Distribute session bytes proportionally across every timeframe bucket overlapped by [firstU .. lastU]!
                    DateTime clampStart = firstU < startUtc ? startUtc : firstU;
                    DateTime clampEnd = lastU > endUtc ? endUtc : lastU;
                    int bStart = ClampInt((int)Math.Floor((clampStart - startUtc).TotalSeconds / sliceSec), 0, bucketCount - 1);
                    int bEnd = ClampInt((int)Math.Floor((clampEnd - startUtc).TotalSeconds / sliceSec), bStart, bucketCount - 1);
                    int spanBuckets = Math.Max(1, (bEnd - bStart) + 1);
                    long perBucket = Math.Max(1L, tr.TotalBytes / spanBuckets);
                    for (int b = bStart; b <= bEnd; b++)
                    {
                        bucketBytes[b] += perBucket;
                        bucketFlows[b]++;
                    }
                }
            }

            // Also incorporate ForensicHeatmapReport CalendarDays when spanning multiple days
            if (_latestHeatmap != null && _latestHeatmap.CalendarDays != null && totalDays >= 1.5)
            {
                for (int i = 0; i < _latestHeatmap.CalendarDays.Count; i++)
                {
                    HeatmapDayBucket db = _latestHeatmap.CalendarDays[i];
                    if (db == null || db.TotalBytes <= 0 || string.IsNullOrEmpty(db.DateKey)) continue;
                    DateTime dayDt;
                    if (!DateTime.TryParseExact(db.DateKey, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out dayDt))
                        continue;
                    if (dayDt < startUtc.Date || dayDt > endUtc.Date) continue;
                    int idx = ClampInt((int)Math.Floor(((dayDt.AddHours(12) - startUtc).TotalSeconds / totalSec) * bucketCount), 0, bucketCount - 1);
                    if (bucketBytes[idx] < db.TotalBytes)
                    {
                        if (sumBytes == 0) sumBytes += db.TotalBytes;
                        bucketBytes[idx] = db.TotalBytes;
                        if (db.SessionCount > bucketFlows[idx]) bucketFlows[idx] = db.SessionCount;
                    }
                }
            }

            long maxB = 1;
            for (int i = 0; i < bucketCount; i++)
            {
                if (bucketBytes[i] > maxB) maxB = bucketBytes[i];
            }

            TextBlock summary = WidgetTheme.MakeSingleLineText(
                string.Format(
                    CultureInfo.InvariantCulture,
                    "Measured Data: {0} across {1} intervals + Top Connections",
                    ForensicTransferStore.FormatByteSize(sumBytes),
                    bucketCount),
                9.8,
                FontWeights.Bold,
                WidgetTheme.BrushAmberBright,
                WidgetTheme.FontMono);
            summary.Margin = new Thickness(0, 0, 0, 4);
            SetRow(summary, 0);
            root.Children.Add(summary);

            int gridCols = bucketCount <= 7 ? bucketCount : (int)Math.Ceiling(bucketCount / 2.0);
            int gridRows = bucketCount <= 7 ? 1 : 2;
            UniformGrid cells = new UniformGrid { Columns = gridCols, Rows = gridRows, Margin = new Thickness(0, 0, 0, 4) };
            for (int i = 0; i < bucketCount; i++)
            {
                DateTime sliceStart = startUtc.AddSeconds(sliceSec * i);
                double ratio = (sumBytes > 0 && bucketBytes[i] > 0)
                    ? (Math.Log10(1.0 + bucketBytes[i]) / Math.Log10(1.0 + maxB))
                    : 0.0;

                Brush fill;
                Brush bd;
                ResolveThermalBrushes(ratio, ratio > 0.88, out fill, out bd);

                Border cell = new Border
                {
                    Background = fill,
                    BorderBrush = bd,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(4),
                    Margin = new Thickness(1.5),
                    Padding = new Thickness(4, 2, 4, 2),
                    IsHitTestVisible = false
                };
                StackPanel sp = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
                string slotLbl = totalSec <= 180000.0
                    ? sliceStart.ToString("HH:mm", CultureInfo.InvariantCulture) + "Z"
                    : sliceStart.ToString("MM-dd", CultureInfo.InvariantCulture);
                sp.Children.Add(WidgetTheme.MakeSingleLineText(slotLbl, 8.6, FontWeights.Bold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono));
                sp.Children.Add(WidgetTheme.MakeSingleLineText(ForensicTransferStore.FormatByteSize(bucketBytes[i]), 9.8, FontWeights.ExtraBold, WidgetTheme.BrushSoftWhite, WidgetTheme.FontMono));
                cell.Child = sp;
                cells.Children.Add(cell);
            }
            SetRow(cells, 1);
            root.Children.Add(cells);

            // Bottom half: Top Connection Heat Tiles for this exact timeframe!
            List<ConnectionHeatEntry> topConns = BuildActiveOrTimeframeConnections(startUtc, endUtc, false);
            int showTop = Math.Min(3, topConns.Count);
            if (showTop > 0)
            {
                long topMax = Math.Max(1L, topConns[0].TotalBytes);
                UniformGrid connStrip = new UniformGrid { Columns = showTop, Rows = 1 };
                for (int i = 0; i < showTop; i++)
                {
                    ConnectionHeatEntry ce = topConns[i];
                    double cRatio = ce.TotalBytes > 0
                        ? (Math.Log10(1.0 + ce.TotalBytes) / Math.Log10(1.0 + topMax))
                        : 0.35;
                    Brush cFill;
                    Brush cBd;
                    ResolveThermalBrushes(cRatio, ce.IsNonFvey, out cFill, out cBd);

                    Border cb = new Border
                    {
                        Background = cFill,
                        BorderBrush = cBd,
                        BorderThickness = new Thickness(1),
                        CornerRadius = new CornerRadius(4),
                        Margin = new Thickness(1.5, 1, 1.5, 0),
                        Padding = new Thickness(6, 2, 6, 2),
                        IsHitTestVisible = false
                    };
                    StackPanel csp = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
                    csp.Children.Add(WidgetTheme.MakeSingleLineText(
                        ce.ProcessOrService + " · " + (ce.TotalBytes > 0 ? ForensicTransferStore.FormatByteSize(ce.TotalBytes) : ce.ProtocolService),
                        9.0,
                        FontWeights.Bold,
                        WidgetTheme.BrushSoftWhite,
                        WidgetTheme.FontMono));
                    csp.Children.Add(WidgetTheme.MakeSingleLineText(
                        ce.EndpointLabel + " [" + ce.CountryCode + "]",
                        8.6,
                        FontWeights.Normal,
                        cBd,
                        WidgetTheme.FontMono));
                    cb.Child = csp;
                    connStrip.Children.Add(cb);
                }
                SetRow(connStrip, 2);
                root.Children.Add(connStrip);
            }

            host.Children.Add(root);
        }

        private static void ResolveThermalBrushes(double intensity, bool highRiskAccent, out Brush fill, out Brush border)
        {
            if (intensity <= 0.001)
            {
                fill = BrushHeatCold;
                border = WidgetTheme.BrushBorder;
            }
            else if (highRiskAccent && intensity >= 0.68)
            {
                fill = BrushHeatHot;
                border = WidgetTheme.BrushCrimsonBright;
            }
            else if (intensity < 0.38)
            {
                fill = BrushHeatLow;
                border = WidgetTheme.BrushCyan;
            }
            else if (intensity < 0.72)
            {
                fill = BrushHeatMid;
                border = WidgetTheme.BrushEmerald;
            }
            else
            {
                fill = BrushHeatWarm;
                border = WidgetTheme.BrushAmberBright;
            }
        }

        private void RenderTopThreatsBody(Grid host, DateTime startUtc, DateTime endUtc, Rect slotBounds)
        {
            StackPanel sp = new StackPanel();
            int maxRows = ClampInt((int)Math.Floor((slotBounds.Height - 38.0) / 26.0), 3, 10);
            int shown = 0;

            if (_latestSnapshot != null && _latestSnapshot.RecentBlockedEvents != null)
            {
                for (int i = 0; i < _latestSnapshot.RecentBlockedEvents.Count && shown < maxRows; i++)
                {
                    FirewallEventRecord b = _latestSnapshot.RecentBlockedEvents[i];
                    if (!IsBlockedEventRelevantToMode(b, startUtc, endUtc)) continue;
                    shown++;

                    Grid row = new Grid { Margin = new Thickness(0, 1, 0, 1) };
                    row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                    row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                    string target = !string.IsNullOrEmpty(b.Domain) && b.Domain != "—" ? (b.Domain + " (" + b.RemoteIp + ")") : b.RemoteIp;
                    TextBlock t1 = WidgetTheme.MakeSingleLineText("⛔ " + target + " · " + (b.ProcessDisplay ?? "System"), 10.2, FontWeights.SemiBold, WidgetTheme.BrushSoftWhite, WidgetTheme.FontMono);
                    SetColumn(t1, 0);
                    row.Children.Add(t1);

                    StackPanel rightMeta = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(8, 0, 0, 0) };
                    string blkIso = CountryFlagDrawingRenderer.NormalizeIso2ForFlag(b.CountryCode);
                    if (!string.IsNullOrEmpty(blkIso))
                    {
                        FrameworkElement blkFlag = CountryFlagDrawingRenderer.CreateFlagElement(blkIso, 18, 12);
                        blkFlag.Margin = new Thickness(0, 0, 5, 0);
                        rightMeta.Children.Add(blkFlag);
                    }
                    TextBlock t2 = WidgetTheme.MakeSingleLineText(
                        CountryCatalog.GetCleanFullCountryName(b.CountryCode, b.CountryName) + " · " + Math.Max(1, b.HitCount) + "x",
                        9.8,
                        FontWeights.Bold,
                        WidgetTheme.BrushCrimsonBright,
                        WidgetTheme.FontUi);
                    rightMeta.Children.Add(t2);
                    SetColumn(rightMeta, 1);
                    row.Children.Add(rightMeta);

                    Border rb = new Border
                    {
                        Background = WidgetTheme.BrushInputBg,
                        BorderBrush = WidgetTheme.BrushBorder,
                        BorderThickness = new Thickness(1),
                        CornerRadius = new CornerRadius(4),
                        Padding = new Thickness(6, 2.5, 6, 2.5),
                        Margin = new Thickness(0, 0, 0, 3),
                        Child = row,
                        IsHitTestVisible = false
                    };
                    sp.Children.Add(rb);
                }
            }

            if (shown == 0)
            {
                sp.Children.Add(WidgetTheme.MakeSingleLineText(
                    _activePreset == "live" ? "0 active blocked threat events right now." : "0 blocked threat events in selected timeframe.",
                    10.8,
                    FontWeights.SemiBold,
                    WidgetTheme.BrushEmerald,
                    WidgetTheme.FontUi));
            }
            host.Children.Add(sp);
        }

        private void RenderDomainInfraBody(Grid host, DateTime startUtc, DateTime endUtc, Rect slotBounds)
        {
            StackPanel sp = new StackPanel();
            int maxRows = ClampInt((int)Math.Floor((slotBounds.Height - 56.0) / 25.0), 3, 9);
            int resolvedCount = 0;
            int cdnMaskedCount = 0;
            List<string> lines = new List<string>();
            HashSet<string> seenDom = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            if (_latestSnapshot != null && _latestSnapshot.ActiveConnections != null)
            {
                for (int i = 0; i < _latestSnapshot.ActiveConnections.Count; i++)
                {
                    ConnectionRecord c = _latestSnapshot.ActiveConnections[i];
                    if (c == null || !IsLiveActiveSocketInWindow(c.TimestampUtcIso, startUtc, endUtc)) continue;
                    string key = (!string.IsNullOrEmpty(c.Domain) && c.Domain != "—") ? c.Domain : c.RemoteIp;
                    if (string.IsNullOrEmpty(key) || c.CountryCode == "LAN" || c.CountryCode == "LO" || !seenDom.Add(key)) continue;

                    DomainInfrastructureProfile prof = DomainInfrastructureResolver.GetFastOrQueueAsync(c.Domain, c.RemoteIp);
                    if (prof != null)
                    {
                        resolvedCount++;
                        if (prof.IsBehindReverseProxyOrCdn) cdnMaskedCount++;
                        if (lines.Count < maxRows)
                        {
                            lines.Add(string.Format("{0} → NS: {1} | Host: {2}",
                                key,
                                prof.AuthoritativeDnsSummary ?? "—",
                                prof.WebHostingSummary ?? "—"));
                        }
                    }
                }
            }

            TextBlock hdr = WidgetTheme.MakeSingleLineText(
                string.Format(CultureInfo.InvariantCulture, "Tracked Endpoints: {0}   ·   CDN / Reverse-Proxy Masked: {1}", resolvedCount, cdnMaskedCount),
                10.2,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            hdr.Margin = new Thickness(0, 0, 0, 4);
            sp.Children.Add(hdr);

            for (int i = 0; i < lines.Count; i++)
            {
                Border row = new Border
                {
                    Background = WidgetTheme.BrushInputBg,
                    BorderBrush = WidgetTheme.BrushBorder,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(4),
                    Padding = new Thickness(6, 2.5, 6, 2.5),
                    Margin = new Thickness(0, 0, 0, 3),
                    Child = WidgetTheme.MakeSingleLineText(lines[i], 9.9, FontWeights.Normal, WidgetTheme.BrushTextPrimary, WidgetTheme.FontMono),
                    IsHitTestVisible = false
                };
                sp.Children.Add(row);
            }
            if (lines.Count == 0)
            {
                sp.Children.Add(WidgetTheme.MakeSingleLineText(
                    "No external web domains observed in timeframe.",
                    10.6,
                    FontWeights.Normal,
                    WidgetTheme.BrushTextSecondary,
                    WidgetTheme.FontUi));
            }
            host.Children.Add(sp);
        }

        private void RenderSandboxPulseBody(Grid host, Rect slotBounds)
        {
            int decoyListening = 0;
            int totalTrapHits = 0;
            int tripwiresIntact = 0;
            int tripwiresTripped = 0;
            string latestEvent = "Honeypot virtual environment armed & listening for lateral probes.";

            if (_latestThreatVault != null)
            {
                if (_latestThreatVault.DecoyPorts != null)
                {
                    for (int i = 0; i < _latestThreatVault.DecoyPorts.Count; i++)
                    {
                        DecoyPortListenerStatus dp = _latestThreatVault.DecoyPorts[i];
                        if (dp == null) continue;
                        if ((dp.State ?? "").IndexOf("LISTENING", StringComparison.OrdinalIgnoreCase) >= 0) decoyListening++;
                        totalTrapHits += Math.Max(0, dp.TotalHits);
                    }
                }
                if (_latestThreatVault.TripwireFiles != null)
                {
                    for (int i = 0; i < _latestThreatVault.TripwireFiles.Count; i++)
                    {
                        TripwireDecoyFileRecord tf = _latestThreatVault.TripwireFiles[i];
                        if (tf == null) continue;
                        if (string.Equals(tf.Status, "INTACT", StringComparison.OrdinalIgnoreCase)) tripwiresIntact++;
                        else if (string.Equals(tf.Status, "TRIPPED", StringComparison.OrdinalIgnoreCase)) tripwiresTripped++;
                    }
                }
                if (_latestThreatVault.Incidents != null && _latestThreatVault.Incidents.Count > 0)
                {
                    DeceptionIncidentEventRecord inc = _latestThreatVault.Incidents[0];
                    if (inc != null)
                    {
                        latestEvent = (inc.TargetArtifact ?? "Sandbox Trap") + " ← " + (inc.AttackerIpOrAccount ?? "—");
                    }
                }
            }

            StackPanel sp = new StackPanel();
            UniformGrid mini = new UniformGrid { Columns = 3, Margin = new Thickness(0, 0, 0, 6) };
            mini.Children.Add(MakeMiniStatPill("SANDBOX PORTS", decoyListening.ToString(CultureInfo.InvariantCulture), WidgetTheme.BrushEmerald));
            mini.Children.Add(MakeMiniStatPill("TRAP SESSIONS", totalTrapHits.ToString(CultureInfo.InvariantCulture), totalTrapHits > 0 ? WidgetTheme.BrushCrimsonBright : WidgetTheme.BrushCyan));
            mini.Children.Add(MakeMiniStatPill("TRIPWIRES", tripwiresTripped > 0 ? (tripwiresTripped + " TRIPPED") : (tripwiresIntact + " OK"), tripwiresTripped > 0 ? WidgetTheme.BrushCrimsonBright : WidgetTheme.BrushEmerald));
            sp.Children.Add(mini);

            Border evBd = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = totalTrapHits > 0 || tripwiresTripped > 0 ? WidgetTheme.BrushCrimson : WidgetTheme.BrushRoyalPurpleOutline,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(7, 4, 7, 4),
                Child = WidgetTheme.MakeSingleLineText("🖥 " + latestEvent, 10.0, FontWeights.SemiBold, WidgetTheme.BrushSoftWhite, WidgetTheme.FontMono),
                IsHitTestVisible = false
            };
            sp.Children.Add(evBd);
            host.Children.Add(sp);
        }

        private static Border MakeMiniStatPill(string lbl, string val, Brush accent)
        {
            Border b = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 3, 6, 3),
                Margin = new Thickness(0, 0, 4, 0),
                IsHitTestVisible = false
            };
            StackPanel sp = new StackPanel();
            sp.Children.Add(WidgetTheme.MakeSingleLineText(lbl, 8.5, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono));
            sp.Children.Add(WidgetTheme.MakeSingleLineText(val, 12.8, FontWeights.ExtraBold, accent, WidgetTheme.FontMono));
            b.Child = sp;
            return b;
        }
    }
}
