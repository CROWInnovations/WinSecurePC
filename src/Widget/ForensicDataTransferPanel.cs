using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    /// <summary>
    /// Forensic Connection Speed & Data Transfer History query workspace inside Traffic Analysis:
    /// - Queries per-connection type (Ethernet / Wi-Fi / VPN / Container), IP, MAC address, site/domain,
    ///   browser/service/process, port/protocol, downloaded/uploaded/total bytes, and transfer speed,
    /// - Supports optional Date Range and Specific Time filtering evaluated in the user's active
    ///   Timezone (Zulu/UTC default or Local) and Date Format preference.
    /// </summary>
    public sealed class ForensicDataTransferPanel : Grid
    {
        private sealed class InterfaceOptionItem
        {
            public string FilterKey;
            public string Label;
            public override string ToString() { return Label ?? ""; }
        }

        private readonly Action<string, string, string, string> _requestQueryBackend;
        private readonly Action<int, string, string> _pivotToProcessGraph;
        private readonly Action<string> _setFooterNotice;

        private TextBlock _tzBadgeText;
        private readonly Dictionary<string, Button> _windowPresetBtns = new Dictionary<string, Button>(StringComparer.OrdinalIgnoreCase);
        private string _activeWindowPreset = "12h";
        private bool _suppressTimeframeBoxEditEvents;

        public string ActiveWindowPresetForVerify { get { return _activeWindowPreset; } }
        public bool HasLoadedReport { get { return _latestReport != null; } }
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
        private ComboBox _interfaceFilterCombo;
        private bool _suppressInterfaceComboSync;
        private string _activeInterfaceFilter = "ALL";
        private TextBox _searchFilterBox;

        private Border _interfaceBreakdownStripBorder;
        private WrapPanel _interfaceBreakdownWrap;

        private TextBlock _kpiNicTotalVal;
        private TextBlock _kpiNicTotalSub;
        private TextBlock _kpiMatchedVal;
        private TextBlock _kpiMatchedSub;
        private TextBlock _kpiDownVal;
        private TextBlock _kpiDownSub;
        private TextBlock _kpiUpVal;
        private TextBlock _kpiUpSub;
        private TextBlock _kpiCombinedVal;
        private TextBlock _kpiCombinedSub;
        private TextBlock _kpiPeakSpeedVal;
        private TextBlock _kpiPeakSpeedSub;

        private DataGrid _transferGrid;
        private LiveMapPopoutWindow _activePopoutWin;
        private DataGrid _popoutTransferGrid;
        private TextBlock _popoutSummaryText;
        private ForensicTransferQueryReport _latestReport;
        private string _savedSortPath = "LastSeenUtcIso";
        private ListSortDirection _savedSortDir = ListSortDirection.Descending;

        public DataGrid TransferGrid { get { return _transferGrid; } }

        public ForensicDataTransferPanel(
            Action<string, string, string, string> requestQueryBackend,
            Action<int, string, string> pivotToProcessGraph,
            Action<string> setFooterNotice)
        {
            _requestQueryBackend = requestQueryBackend;
            _pivotToProcessGraph = pivotToProcessGraph;
            _setFooterNotice = setFooterNotice;

            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 0: Date/Time, Interface & Forensic Filter Bar
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 1: 6-Metric Forensic Summary Strip
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 2: Per-Interface MAC, IP & Time-Window Breakdown Strip
            RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // 3: Forensic DataGrid
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 4: Bottom Action Strip

            BuildQueryFilterBar();
            BuildSummaryRibbon();
            BuildPerInterfaceBreakdownStrip();
            BuildForensicGrid();
            BuildBottomActionStrip();

            UserDisplaySettings.SettingsChanged += delegate
            {
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    RefreshTimezoneHintsAndRebind();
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
                Margin = new Thickness(0, 0, 0, 7)
            };

            StackPanel stack = new StackPanel();

            // Row A: Zero-Shift Shared Standard Forensics "Timeframe:" Row + Interface Selector
            StackPanel nicRight = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(10, 0, 0, 0)
            };
            TextBlock nicSep = WidgetTheme.MakeSingleLineText("Interface:", 10.6, FontWeights.SemiBold, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            nicSep.Margin = new Thickness(0, 0, 5, 0);
            nicSep.VerticalAlignment = VerticalAlignment.Center;
            nicRight.Children.Add(nicSep);

            _interfaceFilterCombo = WidgetTheme.MakeDarkComboBox(false, "Differentiate forensic data transfers by network interface (LAN, Wi-Fi, VPN, Virtual Switch) with its MAC & IP");
            _interfaceFilterCombo.Width = 260;
            _interfaceFilterCombo.Height = 24.0;
            _interfaceFilterCombo.MinHeight = 24.0;
            _interfaceFilterCombo.Margin = new Thickness(0);
            _interfaceFilterCombo.VerticalAlignment = VerticalAlignment.Center;
            _interfaceFilterCombo.Items.Add(new InterfaceOptionItem { FilterKey = "ALL", Label = "All Interfaces (Combined)" });
            _interfaceFilterCombo.SelectedIndex = 0;
            _interfaceFilterCombo.SelectionChanged += delegate
            {
                if (_suppressInterfaceComboSync) return;
                InterfaceOptionItem selIf = _interfaceFilterCombo.SelectedItem as InterfaceOptionItem;
                _activeInterfaceFilter = selIf != null && !string.IsNullOrEmpty(selIf.FilterKey) ? selIf.FilterKey : "ALL";
                ExecuteQueryNow();
            };
            nicRight.Children.Add(_interfaceFilterCombo);

            Grid rowA = WidgetTheme.CreateStandardForensicsTimeframeRow(
                _windowPresetBtns,
                delegate(string preset) { SelectTransferWindowPreset(preset, true); },
                delegate
                {
                    _activeWindowPreset = "Custom";
                    SyncTransferPresetButtonsVisual();
                    ExecuteQueryNow();
                },
                nicRight,
                out _tzBadgeText,
                out _fromDateBox,
                out _fromTimeBox,
                out _toDateBox,
                out _toTimeBox);
            rowA.Margin = new Thickness(0, 0, 0, 5);
            TextChangedEventHandler onCustomBoxEdited = delegate
            {
                if (_suppressTimeframeBoxEditEvents) return;
                _activeWindowPreset = "Custom";
                SyncTransferPresetButtonsVisual();
            };
            _fromDateBox.TextChanged += onCustomBoxEdited;
            _fromTimeBox.TextChanged += onCustomBoxEdited;
            _toDateBox.TextChanged += onCustomBoxEdited;
            _toTimeBox.TextChanged += onCustomBoxEdited;
            SelectTransferWindowPreset("12h", false);
            stack.Children.Add(rowA);

            // Row B: Site / IP / MAC / Process / Port / Type Search + Query / Clear / Export CSV
            Grid rowB = new Grid();
            rowB.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            rowB.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            rowB.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock searchLbl = MakeLabel("Forensic Filter (Site / IP / MAC / Browser / Process / Port / Type):");
            SetColumn(searchLbl, 0);
            rowB.Children.Add(searchLbl);

            _searchFilterBox = MakeFilterBox(double.NaN, "Filter by domain/site, IP, MAC address, browser, service, process, port, or connection type (Ethernet/Wi-Fi/VPN)...");
            _searchFilterBox.HorizontalAlignment = HorizontalAlignment.Stretch;
            _searchFilterBox.Margin = new Thickness(0, 0, 8, 0);
            _searchFilterBox.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Enter)
                {
                    e.Handled = true;
                    if (ReferenceEquals(s, _fromDateBox) || ReferenceEquals(s, _fromTimeBox) ||
                        ReferenceEquals(s, _toDateBox) || ReferenceEquals(s, _toTimeBox))
                    {
                        _activeWindowPreset = "Custom";
                        SyncTransferPresetButtonsVisual();
                    }
                    ExecuteQueryNow();
                }
            };
            SetColumn(_searchFilterBox, 1);
            rowB.Children.Add(_searchFilterBox);

            StackPanel btnRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            Button queryBtn = WidgetTheme.MakeTacticalButton("Query History", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(11, 3, 11, 3));
            queryBtn.MinHeight = 26;
            queryBtn.Margin = new Thickness(0, 0, 5, 0);
            queryBtn.Click += delegate { ExecuteQueryNow(); };
            btnRow.Children.Add(queryBtn);

            Button clearBtn = WidgetTheme.MakeTacticalButton("Clear", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(9, 3, 9, 3));
            clearBtn.MinHeight = 26;
            clearBtn.Margin = new Thickness(0, 0, 5, 0);
            clearBtn.Click += delegate
            {
                _searchFilterBox.Text = "";
                _activeInterfaceFilter = "ALL";
                SyncInterfaceComboSelection();
                SelectTransferWindowPreset("12h", true);
            };
            btnRow.Children.Add(clearBtn);

            Button exportBtn = WidgetTheme.MakeTacticalButton("Export Forensic CSV", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(10, 3, 10, 3));
            exportBtn.MinHeight = 26;
            exportBtn.Margin = new Thickness(0, 0, 5, 0);
            exportBtn.Click += delegate { ExportCurrentResultsCsv(); };
            btnRow.Children.Add(exportBtn);

            Button screenshotBtn = WidgetTheme.MakeForensicScreenshotButton(
                delegate { return this; },
                delegate { return Window.GetWindow(this); },
                delegate { return "DataTracker-" + (_activeInterfaceFilter ?? "ALL"); },
                _setFooterNotice,
                new Thickness(9, 3, 9, 3));
            screenshotBtn.MinHeight = 26;
            screenshotBtn.Margin = new Thickness(0, 0, 5, 0);
            btnRow.Children.Add(screenshotBtn);

            Button editColsBtn = WidgetTheme.MakeEditColumnsButton(
                delegate { return _transferGrid; },
                _setFooterNotice,
                new Thickness(9, 3, 9, 3));
            editColsBtn.MinHeight = 26;
            editColsBtn.Margin = new Thickness(0, 0, 5, 0);
            btnRow.Children.Add(editColsBtn);

            Button popoutBtn = WidgetTheme.MakeTacticalButton("⧉ Full Screen", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(9, 3, 9, 3));
            popoutBtn.MinHeight = 26;
            popoutBtn.ToolTip = "Open Data Tracker in a dedicated full-screen / secondary-monitor window (with built-in PNG Screenshot button)";
            popoutBtn.Click += delegate { OpenPopoutDataTrackerWindow(); };
            btnRow.Children.Add(popoutBtn);

            SetColumn(btnRow, 2);
            rowB.Children.Add(btnRow);

            stack.Children.Add(rowB);
            bar.Child = stack;
            SetRow(bar, 0);
            Children.Add(bar);
        }

        private void BuildSummaryRibbon()
        {
            Border ribbonBorder = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(8, 5, 8, 5),
                Margin = new Thickness(0, 0, 0, 7)
            };

            Grid g = new Grid();
            for (int c = 0; c < 6; c++)
            {
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            }

            AddSummaryCell(g, 0, "ACTIVE CONNECTION TOTAL", "0 B", "OS NIC Counter", WidgetTheme.BrushCyan, true, out _kpiNicTotalVal, out _kpiNicTotalSub);
            AddSummaryCell(g, 1, "MATCHED SESSIONS", "0", "All Recorded Flows", WidgetTheme.BrushTextPrimary, true, out _kpiMatchedVal, out _kpiMatchedSub);
            AddSummaryCell(g, 2, "QUERIED DOWNLOADED (↓)", "0 B", "Inbound Payload", WidgetTheme.BrushCyan, true, out _kpiDownVal, out _kpiDownSub);
            AddSummaryCell(g, 3, "QUERIED UPLOADED (↑)", "0 B", "Outbound Payload", WidgetTheme.BrushEmerald, true, out _kpiUpVal, out _kpiUpSub);
            AddSummaryCell(g, 4, "QUERIED TOTAL DATA", "0 B", "Combined Transfer", WidgetTheme.BrushTextPrimary, true, out _kpiCombinedVal, out _kpiCombinedSub);
            AddSummaryCell(g, 5, "PEAK FLOW SPEED", "0 B/s", "Measured Peak Rate", WidgetTheme.BrushAmberBright, false, out _kpiPeakSpeedVal, out _kpiPeakSpeedSub);

            ribbonBorder.Child = g;
            SetRow(ribbonBorder, 1);
            Children.Add(ribbonBorder);
        }

        private void BuildPerInterfaceBreakdownStrip()
        {
            _interfaceBreakdownStripBorder = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(8, 5, 8, 3),
                Margin = new Thickness(0, 0, 0, 7),
                Visibility = Visibility.Collapsed
            };
            _interfaceBreakdownWrap = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
            _interfaceBreakdownStripBorder.Child = _interfaceBreakdownWrap;
            SetRow(_interfaceBreakdownStripBorder, 2);
            Children.Add(_interfaceBreakdownStripBorder);
        }

        private static void AddSummaryCell(
            Grid grid,
            int col,
            string title,
            string initVal,
            string initSub,
            Brush valBrush,
            bool rightDivider,
            out TextBlock valTb,
            out TextBlock subTb)
        {
            Border bd = new Border
            {
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, rightDivider ? 1 : 0, 0),
                Padding = new Thickness(col == 0 ? 4 : 10, 1, 8, 1)
            };
            StackPanel sp = new StackPanel();
            sp.Children.Add(WidgetTheme.MakeSingleLineText(title, 9.0, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono));
            valTb = WidgetTheme.MakeSingleLineText(initVal, 12.6, FontWeights.Bold, valBrush, WidgetTheme.FontMono);
            valTb.Margin = new Thickness(0, 1, 0, 1);
            sp.Children.Add(valTb);
            subTb = WidgetTheme.MakeSingleLineText(initSub, 9.6, FontWeights.Normal, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            sp.Children.Add(subTb);
            bd.Child = sp;
            SetColumn(bd, col);
            grid.Children.Add(bd);
        }

        private void BuildForensicGrid()
        {
            _transferGrid = new DataGrid();
            WidgetTheme.StyleDarkDataGrid(_transferGrid);
            WidgetTheme.SetGridCopyNoticeHandler(_transferGrid, _setFooterNotice);

            // Deduplicated, compact, manually resizable + double-click auto-sizable columns
            // (Redundant Type, Local IP & Interface MAC are consolidated in the Interfaces bar above & Interface cell tooltip; preserved in CSV & Copy!)
            DataGridTextColumn dtCol = MakeResizableAutoCol("Date & Time", "DisplayDateTime", "LastSeenUtcIso", true, 124, 140, false);
            _transferGrid.Columns.Add(dtCol);

            DataGridTextColumn ifCol = MakeResizableAutoCol("Interface", "InterfaceSummaryDisplay", "InterfaceSummaryDisplay", false, 82, 112, false);
            ifCol.ElementStyle.Setters.Add(new Setter(FrameworkElement.ToolTipProperty, new System.Windows.Data.Binding("InterfaceTooltipDisplay")));
            _transferGrid.Columns.Add(ifCol);

            _transferGrid.Columns.Add(MakeResizableAutoCol("Dir", "Direction", "Direction", true, 44, 52, false));
            _transferGrid.Columns.Add(MakeResizableAutoCol("Process / Service", "CompactActorDisplay", "ActorDisplay", false, 108, 148, false));
            _transferGrid.Columns.Add(MakeResizableAutoCol("Port / Proto", "PortAndService", "PortAndService", true, 88, 112, false));
            _transferGrid.Columns.Add(MakeResizableAutoCol("Site / Domain", "DisplaySite", "DisplaySite", true, 108, 158, false));

            DataGridTemplateColumn remoteIpCol = WidgetTheme.BuildEndpointWithWhoisColumn(
                "Remote IP",
                "RemoteIpWithCountry",
                "RemoteIp",
                "CanWhoisRemoteIp",
                132,
                double.PositiveInfinity,
                delegate(object rowObj)
                {
                    ForensicTransferRecord rec = rowObj as ForensicTransferRecord;
                    if (rec == null) return;
                    Window ownerWin = Window.GetWindow(this);
                    DomainInfrastructureWindow win = new DomainInfrastructureWindow(ownerWin, rec.DisplaySite, rec.RemoteIp, rec.CountryCode);
                    win.Show();
                    win.Activate();
                    if (_setFooterNotice != null) _setFooterNotice("Opened 3-Layer Domain, DNS & Hosting Infrastructure for " + (!string.IsNullOrEmpty(rec.DisplaySite) && rec.DisplaySite != "—" ? rec.DisplaySite : rec.RemoteIp));
                });
            remoteIpCol.CanUserResize = true;
            remoteIpCol.Width = new DataGridLength(178);
            _transferGrid.Columns.Add(remoteIpCol);
            _transferGrid.Columns.Add(WidgetTheme.MakeCountryFlagColumn("Country", "CountryCode", null, "CountryCode", 118, 180));

            _transferGrid.Columns.Add(WidgetTheme.MakeInfraCol("Registration (WHOIS)", "DomainRegistrationSummary", "DomainInfraTooltip", 136, 215));
            _transferGrid.Columns.Add(WidgetTheme.MakeInfraCol("Auth DNS (NS)", "AuthoritativeDnsSummary", "DomainInfraTooltip", 142, 230));
            _transferGrid.Columns.Add(WidgetTheme.MakeInfraCol("Web Hosting & CDN", "WebHostingSummary", "DomainInfraTooltip", 160, 265));

            _transferGrid.Columns.Add(MakeResizableAutoCol("Peer / GW MAC", "MacAddress", "MacAddress", true, 100, 130, false));
            _transferGrid.Columns.Add(MakeResizableAutoCol("Down (↓)", "DownloadedDisplay", "BytesReceived", true, 66, 78, true));
            _transferGrid.Columns.Add(MakeResizableAutoCol("Up (↑)", "UploadedDisplay", "BytesSent", true, 66, 78, true));
            _transferGrid.Columns.Add(MakeResizableAutoCol("Total", "TotalDataDisplay", "TotalBytes", true, 68, 78, true));
            _transferGrid.Columns.Add(MakeResizableAutoCol("Speed", "SpeedDisplay", "PeakBytesPerSec", true, 78, 106, true));
            _transferGrid.Columns.Add(MakeResizableAutoCol("Verdict", "Verdict", "Verdict", true, 60, 74, false));

            _transferGrid.MouseRightButtonUp += delegate(object sender, MouseButtonEventArgs e)
            {
                OpenTransferGridRowContextMenu(_transferGrid, e);
            };
            _transferGrid.PreviewMouseRightButtonDown += delegate(object sender, MouseButtonEventArgs e)
            {
                DependencyObject dep = e.OriginalSource as DependencyObject;
                while (dep != null && !(dep is DataGridRow))
                {
                    dep = VisualTreeHelper.GetParent(dep);
                }
                DataGridRow row = dep as DataGridRow;
                if (row != null && row.Item != null)
                {
                    row.IsSelected = true;
                    _transferGrid.SelectedItem = row.Item;
                }
            };

            _transferGrid.Sorting += delegate(object sender, DataGridSortingEventArgs e)
            {
                if (!string.IsNullOrEmpty(e.Column.SortMemberPath))
                {
                    _savedSortPath = e.Column.SortMemberPath;
                    _savedSortDir = e.Column.SortDirection == ListSortDirection.Ascending
                        ? ListSortDirection.Descending
                        : ListSortDirection.Ascending;
                }
            };

            _transferGrid.MouseDoubleClick += delegate(object sender, MouseButtonEventArgs e)
            {
                if (ForensicContextMenuBuilder.IsInteractiveButtonOrColumnHeader(e.OriginalSource as DependencyObject)) return;
                PivotSelectedRowToProcessGraph();
            };

            WidgetTheme.RegisterTableColumnManager(_transferGrid, "forensics.data_tracker");
            SetRow(_transferGrid, 3);
            Children.Add(_transferGrid);
        }

        private static DataGridTextColumn MakeResizableAutoCol(
            string header,
            string bindingPath,
            string sortPath,
            bool monoFont,
            double minWidth,
            double initialWidth,
            bool rightAlign)
        {
            DataGridTextColumn col = rightAlign
                ? WidgetTheme.MakeRightAutoCol(header, bindingPath, sortPath, minWidth, double.PositiveInfinity)
                : WidgetTheme.MakeAutoCol(header, bindingPath, monoFont, minWidth, double.PositiveInfinity);
            col.SortMemberPath = string.IsNullOrEmpty(sortPath) ? bindingPath : sortPath;
            col.CanUserResize = true;
            col.Width = new DataGridLength(initialWidth);
            return col;
        }

        private void OpenTransferGridRowContextMenu(DataGrid grid, MouseButtonEventArgs e)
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
            ForensicTransferRecord sel = grid.SelectedItem as ForensicTransferRecord;
            if (sel == null) return;

            Window hostWin = Window.GetWindow(grid);
            ForensicContextTarget target = new ForensicContextTarget
            {
                HeaderTitle = string.Format("{0} · {1}",
                    !string.IsNullOrEmpty(sel.CompactActorDisplay) ? sel.CompactActorDisplay : "Data Session",
                    !string.IsNullOrEmpty(sel.DisplaySite) && sel.DisplaySite != "—" ? sel.DisplaySite : (sel.RemoteIp ?? "Endpoint")),
                HeaderSubtitle = string.Format("DATA TRACKER · {0} {1} · ↓ {2} ↑ {3} ({4})",
                    sel.Direction ?? "OUT",
                    sel.PortAndService ?? "TCP",
                    sel.DownloadedDisplay ?? "0 B",
                    sel.UploadedDisplay ?? "0 B",
                    sel.Verdict ?? "TRACKED"),
                Pid = sel.ProcessId,
                ProcessOrServiceName = sel.ActorDisplay,
                ExecutablePath = sel.ProcessPath,
                Domain = sel.SiteOrDomain,
                RemoteIp = sel.RemoteIp,
                RemotePort = sel.RemotePort,
                CountryCode = sel.CountryCode,
                ModalOwnerWindow = hostWin
            };

            ContextMenu cm = ForensicContextMenuBuilder.CreateUniversalMenu(grid, target, delegate(ContextMenu m)
            {
                m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("CLIPBOARD & RECORD EXPORT"));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "📋 Copy Forensic Record (Includes Local IP & NIC MAC)",
                    WidgetTheme.BrushTextPrimary,
                    true,
                    delegate
                    {
                        try
                        {
                            Clipboard.SetText(string.Format("{0} | {1} ({2}) | Local={3} MAC={4} | {5} | {6} | {7} | {8} | PeerMAC={9} | Down={10} Up={11} Total={12} Speed={13} | {14}",
                                sel.DisplayDateTime, sel.InterfaceSummaryDisplay, sel.ConnectionType, sel.LocalIpDisplay, sel.InterfaceMacDisplay,
                                sel.Direction, sel.ActorDisplay, sel.PortAndService, sel.DisplaySite + " " + sel.RemoteIpWithCountry,
                                sel.MacAddress, sel.DownloadedDisplay, sel.UploadedDisplay, sel.TotalDataDisplay, sel.SpeedDisplay, sel.Verdict));
                            if (_setFooterNotice != null) _setFooterNotice("Copied full Data Tracker forensic record to clipboard.");
                        }
                        catch { }
                    }));
            });

            cm.PlacementTarget = grid;
            cm.Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint;
            cm.IsOpen = true;
            e.Handled = true;
        }

        public void FilterAndQueryBySearchToken(string searchToken)
        {
            _activeInterfaceFilter = "ALL";
            if (_searchFilterBox != null)
            {
                _searchFilterBox.Text = (searchToken ?? "").Trim();
            }
            SyncInterfaceComboSelection();
            ExecuteQueryNow();
        }

        private void BuildBottomActionStrip()
        {
            Grid strip = new Grid { Margin = new Thickness(0, 6, 0, 0) };
            strip.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            strip.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            strip.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            Button pivotBtn = WidgetTheme.MakeTacticalButton("❖ Open Process & Lineage Flow Graph", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 3.5, 10, 3.5));
            pivotBtn.Margin = new Thickness(0, 0, 7, 0);
            pivotBtn.ToolTip = "Inspect full PPID/PID lineage, Windows Services, Registry persistence, and flow graph for the selected transfer session";
            pivotBtn.Click += delegate { PivotSelectedRowToProcessGraph(); };
            SetColumn(pivotBtn, 0);
            strip.Children.Add(pivotBtn);

            Button copyRowBtn = WidgetTheme.MakeTacticalButton("Copy Forensic Record", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 3.5, 10, 3.5));
            copyRowBtn.Click += delegate
            {
                ForensicTransferRecord sel = _transferGrid.SelectedItem as ForensicTransferRecord;
                if (sel == null && _transferGrid.Items.Count > 0) sel = _transferGrid.Items[0] as ForensicTransferRecord;
                if (sel != null)
                {
                    string line = string.Format(
                        "{0} | {1} ({2}) | {3} {4} | {5} | Site: {6} | Remote: {7} | MAC: {8} | Down: {9} | Up: {10} | Total: {11} | Speed: {12}",
                        sel.DisplayDateTime, sel.ConnectionType, sel.InterfaceName, sel.Direction, sel.PortAndService,
                        sel.ActorDisplay, sel.DisplaySite, sel.RemoteIpWithCountry, sel.MacAddress,
                        sel.DownloadedDisplay, sel.UploadedDisplay, sel.TotalDataDisplay, sel.SpeedDisplay);
                    try { Clipboard.SetText(line); } catch { }
                    if (_setFooterNotice != null) _setFooterNotice("Copied forensic transfer record to clipboard.");
                }
            };
            SetColumn(copyRowBtn, 1);
            strip.Children.Add(copyRowBtn);

            TextBlock hint = WidgetTheme.MakeSingleLineText(
                "Tip: Double-click any transfer row to open its Process & Lineage Flow Graph · Dates & times follow Settings (Zulu UTC default)",
                10.2,
                FontWeights.Normal,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontUi);
            hint.HorizontalAlignment = HorizontalAlignment.Right;
            hint.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(hint, 2);
            strip.Children.Add(hint);

            SetRow(strip, 4);
            Children.Add(strip);
        }

        public void SelectInterfaceFilterAndQuery(string interfaceNameOrAll)
        {
            _activeInterfaceFilter = string.IsNullOrWhiteSpace(interfaceNameOrAll) ? "ALL" : interfaceNameOrAll.Trim();
            SyncInterfaceComboSelection();
            ExecuteQueryNow();
        }

        private void SyncInterfaceComboSelection()
        {
            if (_interfaceFilterCombo == null) return;
            _suppressInterfaceComboSync = true;
            try
            {
                int foundIdx = -1;
                for (int i = 0; i < _interfaceFilterCombo.Items.Count; i++)
                {
                    InterfaceOptionItem opt = _interfaceFilterCombo.Items[i] as InterfaceOptionItem;
                    if (opt != null && string.Equals(opt.FilterKey, _activeInterfaceFilter, StringComparison.OrdinalIgnoreCase))
                    {
                        foundIdx = i;
                        break;
                    }
                }
                if (foundIdx < 0 && !string.IsNullOrEmpty(_activeInterfaceFilter) && !string.Equals(_activeInterfaceFilter, "ALL", StringComparison.OrdinalIgnoreCase))
                {
                    _interfaceFilterCombo.Items.Add(new InterfaceOptionItem
                    {
                        FilterKey = _activeInterfaceFilter,
                        Label = _activeInterfaceFilter
                    });
                    foundIdx = _interfaceFilterCombo.Items.Count - 1;
                }
                _interfaceFilterCombo.SelectedIndex = foundIdx >= 0 ? foundIdx : 0;
            }
            finally
            {
                _suppressInterfaceComboSync = false;
            }
        }

        private void RebuildInterfaceDropdownAndBreakdownPills(ForensicTransferQueryReport rep)
        {
            List<ForensicInterfaceBreakdownRow> list = (rep != null && rep.InterfaceBreakdowns != null)
                ? rep.InterfaceBreakdowns
                : new List<ForensicInterfaceBreakdownRow>();

            if (_interfaceFilterCombo != null)
            {
                _suppressInterfaceComboSync = true;
                try
                {
                    _interfaceFilterCombo.Items.Clear();
                    _interfaceFilterCombo.Items.Add(new InterfaceOptionItem
                    {
                        FilterKey = "ALL",
                        Label = "All Interfaces (Combined)"
                    });
                    for (int i = 0; i < list.Count; i++)
                    {
                        ForensicInterfaceBreakdownRow b = list[i];
                        if (b == null || string.IsNullOrEmpty(b.InterfaceName)) continue;
                        string ipPart = !string.IsNullOrEmpty(b.IpAddress) ? (" · " + b.IpAddress) : "";
                        string macPart = (!string.IsNullOrEmpty(b.MacAddress) && b.MacAddress != "—") ? (" · " + b.MacAddress) : "";
                        _interfaceFilterCombo.Items.Add(new InterfaceOptionItem
                        {
                            FilterKey = b.InterfaceName,
                            Label = b.InterfaceName + ipPart + macPart
                        });
                    }
                }
                finally
                {
                    _suppressInterfaceComboSync = false;
                }
                SyncInterfaceComboSelection();
            }

            if (_interfaceBreakdownStripBorder == null || _interfaceBreakdownWrap == null) return;
            _interfaceBreakdownWrap.Children.Clear();
            if (list.Count == 0)
            {
                _interfaceBreakdownStripBorder.Visibility = Visibility.Collapsed;
                return;
            }

            _interfaceBreakdownStripBorder.Visibility = Visibility.Visible;
            TextBlock hdr = WidgetTheme.MakeSingleLineText("INTERFACES IN WINDOW:  ", 9.6, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
            hdr.VerticalAlignment = VerticalAlignment.Center;
            hdr.Margin = new Thickness(2, 0, 4, 2);
            _interfaceBreakdownWrap.Children.Add(hdr);

            for (int i = 0; i < list.Count; i++)
            {
                ForensicInterfaceBreakdownRow b = list[i];
                if (b == null || string.IsNullOrEmpty(b.InterfaceName)) continue;
                bool isSelected = string.Equals(_activeInterfaceFilter, b.InterfaceName, StringComparison.OrdinalIgnoreCase);

                string ipLbl = !string.IsNullOrEmpty(b.IpAddress) ? b.IpAddress : "No IPv4";
                string macLbl = !string.IsNullOrEmpty(b.MacAddress) ? b.MacAddress : "—";
                string spdLbl = (!string.IsNullOrEmpty(b.LinkSpeed) && b.LinkSpeed != "—") ? (" · " + b.LinkSpeed) : "";
                string qBytes = !string.IsNullOrEmpty(b.QueriedTotalText) ? b.QueriedTotalText : ForensicTransferStore.FormatByteSize(b.QueriedTotalBytes);
                string pillLabel = string.Format("{0} ({1}{2}) · IP {3} · MAC {4} · Window: {5}",
                    b.InterfaceName,
                    b.ConnectionType ?? "NIC",
                    spdLbl,
                    ipLbl,
                    macLbl,
                    qBytes);

                Brush fg = isSelected ? WidgetTheme.BrushCyan : (b.IsUp ? WidgetTheme.BrushTextPrimary : WidgetTheme.BrushTextMuted);
                Brush bg = isSelected ? WidgetTheme.BrushCyanDim : WidgetTheme.BrushCardAltBg;
                Brush bd = isSelected ? WidgetTheme.BrushCyan : WidgetTheme.BrushBorder;

                string capturedIf = b.InterfaceName;
                Button pill = WidgetTheme.MakeTacticalButton(pillLabel, fg, bg, bd, new Thickness(8, 2.5, 8, 2.5));
                pill.MinHeight = 23;
                pill.Margin = new Thickness(0, 0, 6, 2);
                pill.ToolTip = string.Format(
                    "Interface: {0} ({1}{2})\nLocal IP: {3}  |  Hardware MAC: {4}\nQueried Window Transfer: {5} (↓ {6} · ↑ {7} across {8} sessions)\nOS Cumulative Total: {9}\nClick to {10}",
                    b.InterfaceName,
                    b.ConnectionType ?? "NIC",
                    spdLbl,
                    ipLbl,
                    macLbl,
                    qBytes,
                    ForensicTransferStore.FormatByteSize(b.QueriedBytesReceived),
                    ForensicTransferStore.FormatByteSize(b.QueriedBytesSent),
                    b.MatchedSessions,
                    !string.IsNullOrEmpty(b.OsTotalText) ? b.OsTotalText : "0 B",
                    isSelected ? "clear interface filter and show all interfaces" : ("filter forensics to " + b.InterfaceName));
                pill.Click += delegate
                {
                    string nextIf = string.Equals(_activeInterfaceFilter, capturedIf, StringComparison.OrdinalIgnoreCase) ? "ALL" : capturedIf;
                    SelectInterfaceFilterAndQuery(nextIf);
                };
                _interfaceBreakdownWrap.Children.Add(pill);
            }
        }

        private void PivotSelectedRowToProcessGraph()
        {
            ForensicTransferRecord sel = _transferGrid != null ? (_transferGrid.SelectedItem as ForensicTransferRecord) : null;
            if (sel == null && _transferGrid != null && _transferGrid.Items.Count > 0)
            {
                sel = _transferGrid.Items[0] as ForensicTransferRecord;
            }
            if (sel != null && _pivotToProcessGraph != null)
            {
                _pivotToProcessGraph(sel.ProcessId, sel.ProcessName, sel.ProcessPath);
            }
        }

        private void SelectTransferWindowPreset(string preset, bool triggerQuery)
        {
            _activeWindowPreset = string.IsNullOrEmpty(preset) ? "12h" : preset;
            SyncTransferPresetButtonsVisual();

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

        private void SyncTransferPresetButtonsVisual()
        {
            WidgetTheme.SyncForensicsTimeframePresets(_windowPresetBtns, _activeWindowPreset);
        }

        public void ExecuteQueryNow()
        {
            if (_requestQueryBackend == null) return;
            if (!string.Equals(_activeWindowPreset, "Custom", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(_activeWindowPreset, "All", StringComparison.OrdinalIgnoreCase))
            {
                SelectTransferWindowPreset(_activeWindowPreset, false);
            }

            UserDisplaySettings disp = UserDisplaySettings.Current;
            string startIso = "";
            string endIso = "";

            DateTime parsedStartUtc;
            bool hasFromInput = !string.IsNullOrWhiteSpace(_fromDateBox.Text) || !string.IsNullOrWhiteSpace(_fromTimeBox.Text);
            if (hasFromInput)
            {
                if (!disp.TryParseQueryBoundaryUtc(_fromDateBox.Text, _fromTimeBox.Text, false, null, out parsedStartUtc))
                {
                    if (_setFooterNotice != null)
                    {
                        _setFooterNotice("Invalid From Date/Time — use active date format (" + disp.FormatDate(DateTime.UtcNow) + ") and HH:MM[:SS].");
                    }
                    return;
                }
                startIso = parsedStartUtc.ToString("o", CultureInfo.InvariantCulture);
            }

            DateTime parsedEndUtc;
            bool hasToInput = !string.IsNullOrWhiteSpace(_toDateBox.Text) || !string.IsNullOrWhiteSpace(_toTimeBox.Text);
            if (hasToInput)
            {
                DateTime? refDay = null;
                if (hasFromInput && !string.IsNullOrWhiteSpace(_fromDateBox.Text) && string.IsNullOrWhiteSpace(_toDateBox.Text))
                {
                    DateTime fromUtcTmp;
                    if (DateTime.TryParse(startIso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out fromUtcTmp))
                    {
                        refDay = disp.ConvertUtcToDisplayZone(fromUtcTmp).Date;
                    }
                }
                if (!disp.TryParseQueryBoundaryUtc(_toDateBox.Text, _toTimeBox.Text, true, refDay, out parsedEndUtc))
                {
                    if (_setFooterNotice != null)
                    {
                        _setFooterNotice("Invalid To Date/Time — use active date format (" + disp.FormatDate(DateTime.UtcNow) + ") and HH:MM[:SS].");
                    }
                    return;
                }
                endIso = parsedEndUtc.ToString("o", CultureInfo.InvariantCulture);
            }

            string q = (_searchFilterBox.Text ?? "").Trim();
            _requestQueryBackend(startIso, endIso, q, _activeInterfaceFilter);
        }

        public void ApplyReport(ForensicTransferQueryReport rep)
        {
            if (rep == null) return;
            _latestReport = rep;

            if (!string.IsNullOrEmpty(rep.SelectedInterfaceFilter))
            {
                _activeInterfaceFilter = rep.SelectedInterfaceFilter;
            }

            if (_tzBadgeText != null)
            {
                _tzBadgeText.Text = UserDisplaySettings.Current.TimezoneShortBadge;
            }

            string nicIpPart = !string.IsNullOrEmpty(rep.ActiveInterfaceIp) ? (" · " + rep.ActiveInterfaceIp) : "";
            string nicMacPart = (!string.IsNullOrEmpty(rep.ActiveInterfaceMac) && rep.ActiveInterfaceMac != "—")
                ? ("NIC MAC " + rep.ActiveInterfaceMac)
                : "Outbound Payload";
            _kpiNicTotalVal.Text = !string.IsNullOrEmpty(rep.ActiveInterfaceTotalText)
                ? rep.ActiveInterfaceTotalText
                : ForensicTransferStore.FormatByteSize(rep.ActiveInterfaceTotalBytes);
            _kpiNicTotalSub.Text = string.Format("{0}{1} · ↓ {2} ↑ {3}",
                string.IsNullOrEmpty(rep.ActiveInterfaceName) ? "NIC" : rep.ActiveInterfaceName,
                nicIpPart,
                ForensicTransferStore.FormatByteSize(rep.ActiveInterfaceRxBytes),
                ForensicTransferStore.FormatByteSize(rep.ActiveInterfaceTxBytes));

            _kpiMatchedVal.Text = rep.MatchedRecordsCount.ToString("N0", CultureInfo.InvariantCulture);
            _kpiMatchedSub.Text = rep.MeasuredRecordsCount > 0
                ? string.Format("{0:N0} EStats byte-metered", rep.MeasuredRecordsCount)
                : (rep.SocketEstatsActive ? "Kernel TCP EStats Ready" : "Run Service/Admin for Socket EStats");

            _kpiDownVal.Text = ForensicTransferStore.FormatByteSize(rep.QueriedBytesReceived);
            _kpiDownSub.Text = rep.QueryWindowSummary ?? "Queried Window";

            _kpiUpVal.Text = ForensicTransferStore.FormatByteSize(rep.QueriedBytesSent);
            _kpiUpSub.Text = nicMacPart;

            _kpiCombinedVal.Text = ForensicTransferStore.FormatByteSize(rep.QueriedTotalBytes);
            _kpiCombinedSub.Text = string.Equals(_activeInterfaceFilter, "ALL", StringComparison.OrdinalIgnoreCase)
                ? ("All Interfaces · " + UserDisplaySettings.Current.TimezoneShortBadge)
                : (_activeInterfaceFilter + " · " + UserDisplaySettings.Current.TimezoneShortBadge);

            _kpiPeakSpeedVal.Text = NetworkProfileInspector.FormatByteRate(rep.QueriedPeakBytesPerSec);
            _kpiPeakSpeedSub.Text = "Peak Measured Session Rate";

            RebuildInterfaceDropdownAndBreakdownPills(rep);

            List<ForensicTransferRecord> rows = rep.Records ?? new List<ForensicTransferRecord>();
            _transferGrid.ItemsSource = rows;
            ICollectionView view = CollectionViewSource.GetDefaultView(_transferGrid.ItemsSource);
            if (view != null && !string.IsNullOrEmpty(_savedSortPath))
            {
                view.SortDescriptions.Clear();
                view.SortDescriptions.Add(new SortDescription(_savedSortPath, _savedSortDir));
            }
            SyncPopoutDataTracker();
        }

        private void RefreshTimezoneHintsAndRebind()
        {
            UserDisplaySettings cur = UserDisplaySettings.Current;
            if (_tzBadgeText != null) _tzBadgeText.Text = cur.TimezoneShortBadge;
            if (_fromDateBox != null) _fromDateBox.ToolTip = "Start date (" + cur.TimezoneShortBadge + ", e.g. " + cur.FormatDate(DateTime.UtcNow) + ")";
            if (_fromTimeBox != null) _fromTimeBox.ToolTip = "Start time (" + cur.TimezoneShortBadge + ", HH:MM or HH:MM:SS)";
            if (_toDateBox != null) _toDateBox.ToolTip = "End date (" + cur.TimezoneShortBadge + ", e.g. " + cur.FormatDate(DateTime.UtcNow) + ")";
            if (_toTimeBox != null) _toTimeBox.ToolTip = "End time (" + cur.TimezoneShortBadge + ", HH:MM or HH:MM:SS)";

            if (!string.Equals(_activeWindowPreset, "All", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(_activeWindowPreset, "Custom", StringComparison.OrdinalIgnoreCase))
            {
                SelectTransferWindowPreset(_activeWindowPreset, true);
                return;
            }

            if (_latestReport != null)
            {
                ApplyReport(_latestReport);
                if (_transferGrid != null) _transferGrid.Items.Refresh();
            }
        }

        private void ExportCurrentResultsCsv()
        {
            List<ForensicTransferRecord> rows = _latestReport != null && _latestReport.Records != null
                ? _latestReport.Records
                : new List<ForensicTransferRecord>();
            if (rows.Count == 0)
            {
                if (_setFooterNotice != null) _setFooterNotice("No forensic transfer records to export.");
                return;
            }

            try
            {
                SaveFileDialog dlg = new SaveFileDialog
                {
                    Title = "Export Forensic Data Transfer & Connection Speed History",
                    Filter = "CSV Files (*.csv)|*.csv|All Files (*.*)|*.*",
                    FileName = "winsecurepc-forensic-transfers-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "Z.csv"
                };
                if (dlg.ShowDialog() != true) return;

                string safeOutPath;
                string pathErr;
                if (!InputSecurityGuard.TryValidateSafeLocalOutputFile(dlg.FileName, null, new string[] { ".csv", ".txt" }, out safeOutPath, out pathErr))
                {
                    if (_setFooterNotice != null) _setFooterNotice("CSV export blocked: " + pathErr);
                    return;
                }

                StringBuilder sb = new StringBuilder(rows.Count * 180);
                sb.AppendLine("FirstSeenUtc,LastSeenUtc,DisplayedDateTime,Interface,ConnectionType,LocalIp,InterfaceMac,Direction,Protocol,LocalPort,RemoteIp,RemotePort,PortAndService,PeerOrGatewayMac,Country,SiteOrDomain,ProcessId,ActorDisplay,BytesDownloaded,BytesUploaded,TotalBytes,AvgBytesPerSec,PeakBytesPerSec,Verdict");
                for (int i = 0; i < rows.Count; i++)
                {
                    ForensicTransferRecord r = rows[i];
                    sb.AppendLine(string.Join(",", new string[]
                    {
                        CsvEsc(r.FirstSeenUtcIso),
                        CsvEsc(r.LastSeenUtcIso),
                        CsvEsc(r.DisplayDateTime),
                        CsvEsc(r.InterfaceName),
                        CsvEsc(r.ConnectionType),
                        CsvEsc(r.LocalIp),
                        CsvEsc(r.InterfaceMacDisplay),
                        CsvEsc(r.Direction),
                        CsvEsc(r.Protocol),
                        r.LocalPort.ToString(CultureInfo.InvariantCulture),
                        CsvEsc(r.RemoteIp),
                        r.RemotePort.ToString(CultureInfo.InvariantCulture),
                        CsvEsc(r.PortAndService),
                        CsvEsc(r.MacAddress),
                        CsvEsc(r.CountryCode),
                        CsvEsc(r.SiteOrDomain),
                        r.ProcessId.ToString(CultureInfo.InvariantCulture),
                        CsvEsc(r.ActorDisplay),
                        r.ByteTelemetryMeasured ? r.BytesReceived.ToString(CultureInfo.InvariantCulture) : "",
                        r.ByteTelemetryMeasured ? r.BytesSent.ToString(CultureInfo.InvariantCulture) : "",
                        r.ByteTelemetryMeasured ? r.TotalBytes.ToString(CultureInfo.InvariantCulture) : "",
                        r.ByteTelemetryMeasured ? r.AvgBytesPerSec.ToString("0.##", CultureInfo.InvariantCulture) : "",
                        r.ByteTelemetryMeasured ? r.PeakBytesPerSec.ToString("0.##", CultureInfo.InvariantCulture) : "",
                        CsvEsc(r.Verdict)
                    }));
                }
                File.WriteAllText(safeOutPath, sb.ToString(), Encoding.UTF8);
                if (_setFooterNotice != null) _setFooterNotice("Exported " + rows.Count + " forensic transfer records to " + safeOutPath);
            }
            catch (Exception ex)
            {
                if (_setFooterNotice != null) _setFooterNotice("CSV export failed: " + ex.Message);
            }
        }

        private static string CsvEsc(string val)
        {
            return InputSecurityGuard.SanitizeCsvCell(val);
        }

        private static TextBlock MakeLabel(string text)
        {
            TextBlock tb = WidgetTheme.MakeSingleLineText(text, 10.5, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            tb.Margin = new Thickness(0, 0, 5, 2);
            tb.VerticalAlignment = VerticalAlignment.Center;
            return tb;
        }

        private TextBox MakeFilterBox(double width, string tooltip)
        {
            TextBox tb = new TextBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(6, 3, 6, 3),
                Margin = new Thickness(0, 0, 7, 2),
                MinHeight = 25,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.2,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = tooltip
            };
            if (!double.IsNaN(width)) tb.Width = width;
            WidgetTheme.HardenTextInput(tb, (!double.IsNaN(width) && width <= 120) ? 32 : InputSecurityGuard.MaxFilterQueryLength);
            tb.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Enter)
                {
                    e.Handled = true;
                    if (ReferenceEquals(s, _fromDateBox) || ReferenceEquals(s, _fromTimeBox) ||
                        ReferenceEquals(s, _toDateBox) || ReferenceEquals(s, _toTimeBox))
                    {
                        _activeWindowPreset = "Custom";
                        SyncTransferPresetButtonsVisual();
                    }
                    ExecuteQueryNow();
                }
            };
            return tb;
        }

        private static Button MakePresetButton(string label, string tooltip, Action onClick)
        {
            Button b = WidgetTheme.MakeTacticalButton(label, WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2.5, 8, 2.5));
            b.MinHeight = 24;
            b.Margin = new Thickness(0, 0, 4, 2);
            b.ToolTip = tooltip;
            b.Click += delegate { if (onClick != null) onClick(); };
            return b;
        }

        public LiveMapPopoutWindow OpenPopoutDataTrackerWindow()
        {
            if (_activePopoutWin != null && _activePopoutWin.IsVisible)
            {
                _activePopoutWin.Activate();
                return _activePopoutWin;
            }

            Grid popBody = new Grid();
            popBody.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            popBody.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Border sumCard = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 0, 0, 8)
            };
            _popoutSummaryText = WidgetTheme.MakeSingleLineText(
                _latestReport != null
                    ? string.Format("DATA TRACKER  ·  Window: {0}  ·  Sessions: {1:N0}  ·  ↓ {2}  ·  ↑ {3}  ·  Total: {4}",
                        _latestReport.QueryWindowSummary ?? "All",
                        _latestReport.Records != null ? _latestReport.Records.Count : 0,
                        ForensicTransferStore.FormatByteSize(_latestReport.QueriedBytesReceived),
                        ForensicTransferStore.FormatByteSize(_latestReport.QueriedBytesSent),
                        ForensicTransferStore.FormatByteSize(_latestReport.QueriedTotalBytes))
                    : "DATA TRACKER  ·  Live Forensic Data Transfer & Bandwidth Ledger",
                11.4,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            Grid sumGrid = new Grid();
            sumGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            sumGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            SetColumn(_popoutSummaryText, 0);
            sumGrid.Children.Add(_popoutSummaryText);

            Button popEditColsBtn = WidgetTheme.MakeEditColumnsButton(
                delegate { return _popoutTransferGrid; },
                _setFooterNotice,
                new Thickness(8, 2.5, 8, 2.5));
            popEditColsBtn.Margin = new Thickness(8, 0, 0, 0);
            SetColumn(popEditColsBtn, 1);
            sumGrid.Children.Add(popEditColsBtn);

            sumCard.Child = sumGrid;
            SetRow(sumCard, 0);
            popBody.Children.Add(sumCard);

            _popoutTransferGrid = new DataGrid();
            WidgetTheme.StyleDarkDataGrid(_popoutTransferGrid);
            _popoutTransferGrid.Columns.Add(MakeResizableAutoCol("Last Seen", "DisplayDateTime", "LastSeenUtcIso", true, 128, 148, false));
            _popoutTransferGrid.Columns.Add(MakeResizableAutoCol("Interface", "InterfaceSummaryDisplay", "InterfaceSummaryDisplay", false, 92, 128, false));
            _popoutTransferGrid.Columns.Add(MakeResizableAutoCol("Dir", "Direction", "Direction", true, 36, 44, false));
            _popoutTransferGrid.Columns.Add(MakeResizableAutoCol("Process / Service", "CompactActorDisplay", "ActorDisplay", false, 130, 210, false));
            _popoutTransferGrid.Columns.Add(MakeResizableAutoCol("Port / Proto", "PortAndService", "PortAndService", true, 96, 130, false));
            _popoutTransferGrid.Columns.Add(MakeResizableAutoCol("Site / Domain", "DisplaySite", "DisplaySite", true, 140, 250, false));
            _popoutTransferGrid.Columns.Add(MakeResizableAutoCol("Remote IP (CC)", "RemoteIpWithCountry", "RemoteIp", true, 128, 175, false));
            _popoutTransferGrid.Columns.Add(WidgetTheme.MakeCountryFlagColumn("Country", "CountryCode", null, "CountryCode", 122, 185));
            _popoutTransferGrid.Columns.Add(MakeResizableAutoCol("Down (↓)", "DownloadedDisplay", "BytesReceived", true, 78, 96, true));
            _popoutTransferGrid.Columns.Add(MakeResizableAutoCol("Up (↑)", "UploadedDisplay", "BytesSent", true, 78, 96, true));
            _popoutTransferGrid.Columns.Add(MakeResizableAutoCol("Total", "TotalDataDisplay", "TotalBytes", true, 80, 100, true));
            _popoutTransferGrid.Columns.Add(MakeResizableAutoCol("Speed", "SpeedDisplay", "PeakBytesPerSec", true, 86, 128, true));
            _popoutTransferGrid.Columns.Add(MakeResizableAutoCol("Verdict", "Verdict", "Verdict", true, 64, 84, false));
            WidgetTheme.RegisterTableColumnManager(_popoutTransferGrid, "forensics.data_tracker_popout");
            _popoutTransferGrid.MouseDoubleClick += delegate(object sender, MouseButtonEventArgs e)
            {
                if (ForensicContextMenuBuilder.IsInteractiveButtonOrColumnHeader(e.OriginalSource as DependencyObject)) return;
                ForensicTransferRecord sel = _popoutTransferGrid.SelectedItem as ForensicTransferRecord;
                if (sel != null)
                {
                    _transferGrid.SelectedItem = sel;
                    PivotSelectedRowToProcessGraph();
                }
            };
            _popoutTransferGrid.MouseRightButtonUp += delegate(object sender, MouseButtonEventArgs e)
            {
                OpenTransferGridRowContextMenu(_popoutTransferGrid, e);
            };
            if (_latestReport != null && _latestReport.Records != null)
            {
                _popoutTransferGrid.ItemsSource = _latestReport.Records;
            }
            SetRow(_popoutTransferGrid, 1);
            popBody.Children.Add(_popoutTransferGrid);

            _activePopoutWin = new LiveMapPopoutWindow(
                AppDomain.CurrentDomain.BaseDirectory,
                "Forensics — Data Tracker",
                null,
                popBody,
                delegate(bool manual)
                {
                    ExecuteQueryNow();
                    SyncPopoutDataTracker();
                },
                null,
                true);
            _activePopoutWin.Closed += delegate
            {
                _activePopoutWin = null;
                _popoutTransferGrid = null;
                _popoutSummaryText = null;
            };
            _activePopoutWin.Show();
            return _activePopoutWin;
        }

        private void SyncPopoutDataTracker()
        {
            if (_activePopoutWin == null || !_activePopoutWin.IsVisible || _latestReport == null) return;
            if (_popoutSummaryText != null)
            {
                _popoutSummaryText.Text = string.Format("DATA TRACKER  ·  Window: {0}  ·  Sessions: {1:N0}  ·  ↓ {2}  ·  ↑ {3}  ·  Total: {4}",
                    _latestReport.QueryWindowSummary ?? "All",
                    _latestReport.Records != null ? _latestReport.Records.Count : 0,
                    ForensicTransferStore.FormatByteSize(_latestReport.QueriedBytesReceived),
                    ForensicTransferStore.FormatByteSize(_latestReport.QueriedBytesSent),
                    ForensicTransferStore.FormatByteSize(_latestReport.QueriedTotalBytes));
            }
            if (_popoutTransferGrid != null)
            {
                _popoutTransferGrid.ItemsSource = _latestReport.Records;
            }
        }
    }
}
