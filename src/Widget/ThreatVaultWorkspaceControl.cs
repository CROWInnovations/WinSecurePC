using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    public sealed class ThreatStatusBadgeConverter : IValueConverter
    {
        public static readonly ThreatStatusBadgeConverter Instance = new ThreatStatusBadgeConverter();

        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            string s = (value as string ?? "").Trim().ToUpperInvariant();
            if (s.Contains("TAMPER") || s.Contains("TRIPPED") || s.Contains("CRITICAL") || s.Contains("MISSING"))
            {
                return WidgetTheme.BrushCrimsonBright;
            }
            if (s.Contains("UPDATED") || s.Contains("SKIPPED") || s.Contains("ELEVATION") || s.Contains("WARN"))
            {
                return WidgetTheme.BrushAmberBright;
            }
            if (s.Contains("VERIFIED") || s.Contains("INTACT") || s.Contains("LISTENING") || s.Contains("ENABLED"))
            {
                return WidgetTheme.BrushEmerald;
            }
            return WidgetTheme.BrushCyan;
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            return Binding.DoNothing;
        }
    }

    /// <summary>
    /// v5.0.0 Dedicated Threat Vault, System/Boot Baseline, Trip Wire Deception, Decoy Port Sandbox,
    /// Password-Encrypted Malware Quarantine Vault &amp; 5W1H Threat WhitePaper Workspace.
    /// Built strictly to dashboard-ui-ux-design standards: balanced compact spacing, zero bulky hero cards,
    /// theme-matched active tab highlight + 2.6px bold bottom underline, and full Dark/Light mode support.
    /// </summary>
    public sealed class ThreatVaultWorkspaceControl : Grid
    {
        private readonly Window _ownerWindow;
        private readonly string _baseDir;
        private readonly Action _requestRefreshOverview;
        private readonly Action _requestRebuildBaseline;
        private readonly Action<string> _requestRegenerateTripwire; // SlotId or "ALL"
        private readonly Action<string> _requestQuarantineFile;
        private readonly Action<string, Action<string>> _requestRevealSpecimenPassword;
        private readonly Action<string, string> _requestExportSpecimen;
        private readonly Action<string> _requestDeleteSpecimen; // SpecimenId or "ALL"
        private readonly Action<string, string, bool> _requestArchivePqcBundle; // SpecimenId/"ALL", folder, purgeLocal
        private readonly Action<string, string> _requestExportWhitePaper;
        private readonly Action<string> _setFooterNotice;
        private Action<string, string> _requestRestorePqcBundle; // archiveFilePath, optionalPassphrase
        private Action<int, bool> _requestFrozenProcessAction; // pid, true=Terminate / false=Resume

        private Border _subNavBarBorder;
        private Button[] _subTabBtns;
        private Grid[] _subPages;
        private Border[] _subPageBorders;
        private int _activeSubPageIndex;
        private TextBlock _topStatusBadgeText;

        // Sub-Page 0: System & Boot Baseline
        private TextBlock _kpiCpuRamText;
        private TextBlock _kpiProcsSvcsText;
        private TextBlock _kpiFilesPersistText;
        private TextBlock _kpiUpdatesTamperText;
        private TextBlock _kpiBootVerdictText;
        private TextBlock _bootDetailLineText;
        private TextBox _baselineFilterBox;
        private DataGrid _baselineGrid;

        // Sub-Page 1: Trip Wires & Decoy Port Traps
        private TextBlock _tripwireSummaryBadge;
        private TextBlock _portsFirewallHeaderText;
        private ComboBox _frozenProcessesCombo;
        private Button _btnResumeFrozenProc;
        private Button _btnTerminateFrozenProc;
        private DataGrid _tripwireGrid;
        private DataGrid _decoyPortsGrid;
        private DataGrid _incidentsGrid;

        // Sub-Page 2: Password-Encrypted Malware Vault
        private TextBlock _vaultUsageBadge;
        private CheckBox _chkPurgeAfterPqcArchive;
        private PasswordBox _restoreCrossPcPassBox;
        private TextBlock _selectedSpecimenLabel;
        private TextBox _specimenPasswordReadoutBox;
        private string _revealedPlainPassword = "";
        private string _revealedSpecimenId = "";
        private DataGrid _vaultGrid;

        // Sub-Page 3: 5W1H WhitePapers & IOC Reports
        private DataGrid _whitePaperGrid;
        private TextBlock _wpTitleText;
        private TextBlock _wpChainHashText;
        private TextBox _wpMarkdownReaderBox;

        // Sub-Page 4: v6.2.0 Simulated Honeypot Sandbox Virtual Environment Monitor
        private HoneypotSandboxMonitorControl _sandboxMonitor;

        private ThreatVaultOverviewReport _currentReport;

        public HoneypotSandboxMonitorControl SandboxMonitor
        {
            get { return _sandboxMonitor; }
        }

        public int ActiveSubPageIndex
        {
            get { return _activeSubPageIndex; }
        }

        public DataGrid ActivePrimaryGrid
        {
            get
            {
                if (_activeSubPageIndex == 0) return _baselineGrid;
                if (_activeSubPageIndex == 1) return _tripwireGrid;
                if (_activeSubPageIndex == 2) return _vaultGrid;
                if (_activeSubPageIndex == 4 && _sandboxMonitor != null) return _sandboxMonitor.SessionsGrid;
                return _whitePaperGrid;
            }
        }

        public ThreatVaultWorkspaceControl(
            Window ownerWindow,
            string baseDir,
            Action requestRefreshOverview,
            Action requestRebuildBaseline,
            Action<string> requestRegenerateTripwire,
            Action<string> requestQuarantineFile,
            Action<string, Action<string>> requestRevealSpecimenPassword,
            Action<string, string> requestExportSpecimen,
            Action<string> requestDeleteSpecimen,
            Action<string, string, bool> requestArchivePqcBundle,
            Action<string, string> requestExportWhitePaper,
            Action<string> setFooterNotice)
        {
            _ownerWindow = ownerWindow;
            _baseDir = string.IsNullOrEmpty(baseDir) ? AppDomain.CurrentDomain.BaseDirectory : baseDir;
            _requestRefreshOverview = requestRefreshOverview;
            _requestRebuildBaseline = requestRebuildBaseline;
            _requestRegenerateTripwire = requestRegenerateTripwire;
            _requestQuarantineFile = requestQuarantineFile;
            _requestRevealSpecimenPassword = requestRevealSpecimenPassword;
            _requestExportSpecimen = requestExportSpecimen;
            _requestDeleteSpecimen = requestDeleteSpecimen;
            _requestArchivePqcBundle = requestArchivePqcBundle;
            _requestExportWhitePaper = requestExportWhitePaper;
            _setFooterNotice = setFooterNotice;

            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            BuildTopSubNavigationBar();

            Grid stage = new Grid();
            _subPages = new Grid[]
            {
                BuildSystemAndBootBaselineSubPage(),
                BuildTripwiresAndPortTrapsSubPage(),
                BuildEncryptedMalwareVaultSubPage(),
                BuildWhitePaperAndIocsSubPage(),
                BuildHoneypotSandboxSubPage()
            };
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
                SurfaceThemePalette.ApplyShadedSurfaceToContainer(wrap, wrap, SurfaceColorCatalog.GetThreatVaultSubTabSurfaceKey(i));
                _subPageBorders[i] = wrap;
                stage.Children.Add(wrap);
            }
            SetRow(stage, 1);
            Children.Add(stage);

            SwitchSubPage(0);

            UserDisplaySettings.SettingsChanged += delegate
            {
                Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Background, new Action(delegate
                {
                    SwitchSubPage(_activeSubPageIndex);
                }));
            };
        }

        public void SetRestorePqcBundleHandler(Action<string, string> handler)
        {
            _requestRestorePqcBundle = handler;
        }

        public void SetFrozenProcessActionHandler(Action<int, bool> handler)
        {
            _requestFrozenProcessAction = handler;
        }

        private void BuildTopSubNavigationBar()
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
                "🛡  System & Boot Baseline",
                "◈  Trip Wires & Port Traps",
                "🔐  Encrypted Malware Vault",
                "📄  5W1H WhitePaper & IOCs",
                "🖥  Honeypot Sandbox"
            };
            _subTabBtns = new Button[titles.Length];
            for (int i = 0; i < titles.Length; i++)
            {
                int captured = i;
                Button b = WidgetTheme.MakeCardDeckTabButton(
                    titles[i],
                    WidgetTheme.BrushTextSecondary,
                    Brushes.Transparent,
                    Brushes.Transparent,
                    new Thickness(12, 6, 12, 6));
                b.FontSize = 12.0;
                b.Click += delegate { SwitchSubPage(captured); };
                _subTabBtns[i] = b;
                tabs.Children.Add(b);
            }
            SetColumn(tabs, 0);
            g.Children.Add(tabs);

            _topStatusBadgeText = WidgetTheme.MakeSingleLineText(
                "CNSA 2.0 ML-DSA-87 Baseline & Multi-Profile Stealth Deception Active",
                10.2,
                FontWeights.SemiBold,
                WidgetTheme.BrushEmerald,
                WidgetTheme.FontMono);
            Border statusPill = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2.5, 8, 2.5),
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(10, 0, 10, 4),
                Child = _topStatusBadgeText
            };
            SetColumn(statusPill, 1);
            g.Children.Add(statusPill);

            Button btnRefresh = WidgetTheme.MakeTacticalButton(
                "↻ Refresh",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCardBg,
                WidgetTheme.BrushCyan,
                new Thickness(10, 4, 10, 4));
            btnRefresh.FontSize = 11.4;
            btnRefresh.Margin = new Thickness(0, 0, 2, 4);
            btnRefresh.Click += delegate
            {
                if (_requestRefreshOverview != null) _requestRefreshOverview();
            };
            SetColumn(btnRefresh, 2);
            g.Children.Add(btnRefresh);

            bar.Child = g;
            SetRow(bar, 0);
            Children.Add(bar);
        }

        public Button[] SubTabButtons { get { return _subTabBtns; } }
        public Action OnSubPageChanged { get; set; }

        public void SwitchSubPage(int subIndex)
        {
            if (_subPages == null || _subPages.Length == 0) return;
            if (subIndex < 0 || subIndex >= _subPages.Length) subIndex = 0;
            _activeSubPageIndex = subIndex;

            // Auto-mask any revealed specimen password whenever switching sub-tabs
            if (subIndex != 2)
            {
                MaskPasswordReadout();
            }

            if (_subNavBarBorder != null)
            {
                SurfaceThemePalette.ApplyTabBannerStrip(_subNavBarBorder, "banner.sub_tabs");
            }

            for (int i = 0; i < _subPages.Length; i++)
            {
                bool active = (i == subIndex);
                _subPages[i].Visibility = active ? Visibility.Visible : Visibility.Collapsed;
                string subKey = SurfaceColorCatalog.GetThreatVaultSubTabSurfaceKey(i);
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
            if (OnSubPageChanged != null) OnSubPageChanged();
        }

        // ============================================================================================
        // SUB-PAGE 0: SYSTEM, FILELESS PERSISTENCE & BOOTSECTOR / UEFI BASELINE
        // ============================================================================================

        private Grid BuildSystemAndBootBaselineSubPage()
        {
            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            // Row 0: Compact 5-tile KPI & Toolbar strip
            Border kpiBar = MakeCompactPanelBorder(new Thickness(0, 0, 0, 7));
            Grid kpiGrid = new Grid();
            for (int c = 0; c < 5; c++)
            {
                kpiGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            }
            kpiGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            kpiGrid.Children.Add(MakeCompactKpiCell(0, "CALM CPU / RAM BASELINE", out _kpiCpuRamText, WidgetTheme.BrushCyan));
            kpiGrid.Children.Add(MakeCompactKpiCell(1, "STARTUP PROCS / SERVICES", out _kpiProcsSvcsText, WidgetTheme.BrushTextPrimary));
            kpiGrid.Children.Add(MakeCompactKpiCell(2, "HASHED FILES & PERSISTENCE", out _kpiFilesPersistText, WidgetTheme.BrushEmerald));
            kpiGrid.Children.Add(MakeCompactKpiCell(3, "OS UPDATES / TAMPER DRIFT", out _kpiUpdatesTamperText, WidgetTheme.BrushAmberBright));
            kpiGrid.Children.Add(MakeCompactKpiCell(4, "BOOTSECTOR & UEFI CHAIN", out _kpiBootVerdictText, WidgetTheme.BrushEmerald));

            StackPanel actions = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(10, 0, 0, 0)
            };
            _baselineFilterBox = MakeCompactTextBox(175, "Filter binary, driver, WMI, boot...");
            _baselineFilterBox.Margin = new Thickness(0, 0, 8, 0);
            _baselineFilterBox.TextChanged += delegate { RefreshBaselineGridFilter(); };
            actions.Children.Add(_baselineFilterBox);

            Button btnRebuild = WidgetTheme.MakeTacticalButton(
                "🛡 Rebuild Baseline",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(11, 5, 11, 5));
            btnRebuild.FontSize = 11.5;
            btnRebuild.ToolTip = "Re-capture and PQC-seal clean system files, startup processes, WMI/Registry persistence, and MBR/GPT/UEFI boot digests";
            btnRebuild.Click += delegate
            {
                if (_requestRebuildBaseline != null) _requestRebuildBaseline();
            };
            btnRebuild.Margin = new Thickness(0, 0, 6, 0);
            actions.Children.Add(btnRebuild);

            Button editBaselineColsBtn = WidgetTheme.MakeEditColumnsButton(
                delegate { return _baselineGrid; },
                _setFooterNotice,
                new Thickness(8, 3.5, 8, 3.5));
            actions.Children.Add(editBaselineColsBtn);

            SetColumn(actions, 5);
            kpiGrid.Children.Add(actions);

            kpiBar.Child = kpiGrid;
            SetRow(kpiBar, 0);
            root.Children.Add(kpiBar);

            // Row 1: Compact Bootsector & UEFI Digest Strip
            Border bootStrip = MakeCompactPanelBorder(new Thickness(0, 0, 0, 7));
            _bootDetailLineText = WidgetTheme.MakeSingleLineText(
                "Bootsector & UEFI Baseline: Initializing read-only PhysicalDrive0 MBR / GPT / VBR & EFI digests...",
                11.2,
                FontWeights.SemiBold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            bootStrip.Child = _bootDetailLineText;
            SetRow(bootStrip, 1);
            root.Children.Add(bootStrip);

            // Row 2: Baselined System Files, Drivers, BootSectors & Persistence DataGrid
            _baselineGrid = new DataGrid();
            WidgetTheme.StyleDarkDataGrid(_baselineGrid);
            _baselineGrid.Columns.Add(MakeColoredStatusColumn("STATUS", "Status", 95, 145));
            _baselineGrid.Columns.Add(WidgetTheme.MakeAutoCol("CATEGORY", "Category", false, 95, 165));
            _baselineGrid.Columns.Add(WidgetTheme.MakeAutoCol("ARTIFACT / BINARY", "Name", true, 130, 250));
            _baselineGrid.Columns.Add(WidgetTheme.MakeStarCol("LOCATION / REGISTRY / SECTOR", "PathOrLocation", true, 220));
            _baselineGrid.Columns.Add(WidgetTheme.MakeAutoCol("SHA-384 (PQC)", "Sha384Short", true, 150, 210));
            _baselineGrid.Columns.Add(WidgetTheme.MakeRightAutoCol("BYTES", "SizeBytes", "SizeBytes", 68, 115));
            _baselineGrid.Columns.Add(WidgetTheme.MakeAutoCol("SIGNER / VALUE", "SignerSummary", false, 135, 250));
            _baselineGrid.Columns.Add(WidgetTheme.MakeAutoCol("OWNER", "OwnerAccount", false, 105, 180));
            _baselineGrid.Columns.Add(WidgetTheme.MakeAutoCol("MODIFIED", "DisplayLastModified", true, 120, 175));
            WidgetTheme.RegisterTableColumnManager(_baselineGrid, "vault.baseline");
            WidgetTheme.SetGridCopyNoticeHandler(_baselineGrid, _setFooterNotice);
            AttachBaselineGridContextMenu();

            SetRow(_baselineGrid, 2);
            root.Children.Add(_baselineGrid);
            return root;
        }

        // ============================================================================================
        // SUB-PAGE 1: TRIP WIRE HONEYTOKEN DECOYS & ISOLATED INBOUND DECOY PORT SANDBOX TRAPS
        // ============================================================================================

        private Grid BuildTripwiresAndPortTrapsSubPage()
        {
            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1.15, GridUnitType.Star), MinHeight = 165 });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1.0, GridUnitType.Star), MinHeight = 150 });

            // Row 0: Trip Wire Toolbar (Locations, Hashes, Metadata & Regenerate All)
            Border topBar = MakeCompactPanelBorder(new Thickness(0, 0, 0, 7));
            Grid tg = new Grid();
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _tripwireSummaryBadge = WidgetTheme.MakeSingleLineText(
                "Planted Trip Wire Decoys: Synthetic SSH/Cloud/PKI/K8s/DB certs & creds · Kernel SACL Event 4663 + SHA-384 Watch",
                11.4,
                FontWeights.SemiBold,
                WidgetTheme.BrushAmberBright,
                WidgetTheme.FontUi);
            SetColumn(_tripwireSummaryBadge, 0);
            tg.Children.Add(_tripwireSummaryBadge);

            StackPanel btnRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Button btnOpenFolder = WidgetTheme.MakeTacticalButton(
                "📂 Open Selected Folder",
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.BrushCardAltBg,
                WidgetTheme.BrushBorderBright,
                new Thickness(10, 4, 10, 4));
            btnOpenFolder.FontSize = 11.3;
            btnOpenFolder.Margin = new Thickness(0, 0, 8, 0);
            btnOpenFolder.Click += delegate
            {
                TripwireDecoyFileRecord sel = _tripwireGrid.SelectedItem as TripwireDecoyFileRecord;
                if (sel != null && !string.IsNullOrEmpty(sel.DirectoryPath))
                {
                    WidgetTheme.OpenDirectoryInExplorerSafe(sel.DirectoryPath);
                }
                else if (_setFooterNotice != null)
                {
                    _setFooterNotice("Select a Trip Wire decoy row first to inspect its folder.");
                }
            };
            btnRow.Children.Add(btnOpenFolder);

            Button btnRegenSelected = WidgetTheme.MakeTacticalButton(
                "↻ Regenerate Selected",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(9, 4, 9, 4));
            btnRegenSelected.FontSize = 11.2;
            btnRegenSelected.Margin = new Thickness(0, 0, 6, 0);
            btnRegenSelected.ToolTip = "Rotate filename and regenerate fresh synthetic credentials, certificates, Canary ID & SHA-384 for the selected decoy";
            btnRegenSelected.Click += delegate
            {
                TripwireDecoyFileRecord sel = _tripwireGrid.SelectedItem as TripwireDecoyFileRecord;
                if (sel != null && _requestRegenerateTripwire != null)
                {
                    _requestRegenerateTripwire(sel.SlotId);
                }
                else if (_setFooterNotice != null)
                {
                    _setFooterNotice("Select a Trip Wire decoy row to regenerate, or click Regenerate All.");
                }
            };
            btnRow.Children.Add(btnRegenSelected);

            Button btnRegenProfile = WidgetTheme.MakeTacticalButton(
                "↻ Regenerate Profile",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(9, 4, 9, 4));
            btnRegenProfile.FontSize = 11.2;
            btnRegenProfile.Margin = new Thickness(0, 0, 6, 0);
            btnRegenProfile.ToolTip = "Regenerate all Trip Wire decoys for the selected row's Windows user profile";
            btnRegenProfile.Click += delegate
            {
                TripwireDecoyFileRecord sel = _tripwireGrid.SelectedItem as TripwireDecoyFileRecord;
                if (sel != null && !string.IsNullOrEmpty(sel.ProfileOwner) && _requestRegenerateTripwire != null)
                {
                    _requestRegenerateTripwire("PROFILE:" + sel.ProfileOwner);
                }
                else if (_setFooterNotice != null)
                {
                    _setFooterNotice("Select any decoy row in the target user profile first.");
                }
            };
            btnRow.Children.Add(btnRegenProfile);

            Button btnRegenAll = WidgetTheme.MakeTacticalButton(
                "↻ Regenerate All Profiles",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushAmberBright,
                new Thickness(10, 4, 10, 4));
            btnRegenAll.FontSize = 11.3;
            btnRegenAll.ToolTip = "Rotate all decoy filenames and regenerate fresh synthetic certs, creds, Canary IDs, and SHA-384 hashes across ALL user profiles";
            btnRegenAll.Click += delegate
            {
                if (_requestRegenerateTripwire != null) _requestRegenerateTripwire("ALL");
            };
            btnRegenAll.Margin = new Thickness(0, 0, 6, 0);
            btnRow.Children.Add(btnRegenAll);

            Button editTripwireColsBtn = WidgetTheme.MakeEditColumnsButton(
                delegate { return _tripwireGrid; },
                _setFooterNotice,
                new Thickness(8, 3.5, 8, 3.5));
            btnRow.Children.Add(editTripwireColsBtn);

            SetColumn(btnRow, 1);
            tg.Children.Add(btnRow);
            topBar.Child = tg;
            SetRow(topBar, 0);
            root.Children.Add(topBar);

            // Row 1: Planted Trip Wire Decoy Files Grid (with inline per-row Regenerate button!)
            _tripwireGrid = new DataGrid { Margin = new Thickness(0, 0, 0, 8) };
            WidgetTheme.StyleDarkDataGrid(_tripwireGrid);
            _tripwireGrid.Columns.Add(MakeColoredStatusColumn("STATUS", "Status", 78, 115));
            _tripwireGrid.Columns.Add(WidgetTheme.MakeAutoCol("PROFILE", "ProfileOwner", true, 82, 130));
            _tripwireGrid.Columns.Add(WidgetTheme.MakeAutoCol("DECOY TYPE", "DecoyCategory", false, 120, 180));
            _tripwireGrid.Columns.Add(WidgetTheme.MakeAutoCol("DECOY FILE NAME", "FileName", true, 165, 250));
            _tripwireGrid.Columns.Add(WidgetTheme.MakeStarCol("FULL LOCATION ON DISK", "FullPath", true, 230));
            _tripwireGrid.Columns.Add(WidgetTheme.MakeAutoCol("CANARY ID", "CanaryId", true, 108, 140));
            _tripwireGrid.Columns.Add(WidgetTheme.MakeAutoCol("FAKE ACCOUNT", "CanaryUsername", true, 125, 175));
            _tripwireGrid.Columns.Add(WidgetTheme.MakeAutoCol("SHA-384 HASH", "Sha384Short", true, 145, 195));
            _tripwireGrid.Columns.Add(WidgetTheme.MakeAutoCol("METADATA", "MetadataSummary", true, 155, 230));
            _tripwireGrid.Columns.Add(WidgetTheme.MakeAutoCol("PLANTED", "DisplayPlantedTime", true, 115, 165));
            _tripwireGrid.Columns.Add(BuildTripwireRegenerateButtonColumn());
            WidgetTheme.RegisterTableColumnManager(_tripwireGrid, "vault.tripwires");
            WidgetTheme.SetGridCopyNoticeHandler(_tripwireGrid, _setFooterNotice);
            AttachTripwireGridContextMenu();

            SetRow(_tripwireGrid, 1);
            root.Children.Add(_tripwireGrid);

            // Row 2: Bottom Split -> Left: Isolated Inbound Decoy Port Sandboxes | Right: Live Deception & Breach Incidents
            Grid bottomSplit = new Grid();
            bottomSplit.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.92, GridUnitType.Star) });
            bottomSplit.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            bottomSplit.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.58, GridUnitType.Star) });

            Border portsCard = MakeCompactPanelBorder(new Thickness(0));
            Grid portsLayout = new Grid();
            portsLayout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            portsLayout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Grid portsHdrBar = new Grid { Margin = new Thickness(2, 0, 0, 5) };
            portsHdrBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            portsHdrBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _portsFirewallHeaderText = WidgetTheme.MakeSingleLineText(
                "ISOLATED INBOUND DECOY PORT SANDBOXES (ZERO-HOST-ACCESS · FIREWALL SCOPED)",
                10.8,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            _portsFirewallHeaderText.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(_portsFirewallHeaderText, 0);
            portsHdrBar.Children.Add(_portsFirewallHeaderText);

            Button editPortsColsBtn = WidgetTheme.MakeEditColumnsButton(
                delegate { return _decoyPortsGrid; },
                _setFooterNotice,
                new Thickness(7, 2, 7, 2));
            editPortsColsBtn.MinHeight = 22;
            editPortsColsBtn.FontSize = 10.3;
            editPortsColsBtn.Margin = new Thickness(6, 0, 0, 0);
            SetColumn(editPortsColsBtn, 1);
            portsHdrBar.Children.Add(editPortsColsBtn);

            SetRow(portsHdrBar, 0);
            portsLayout.Children.Add(portsHdrBar);

            _decoyPortsGrid = new DataGrid();
            WidgetTheme.StyleDarkDataGrid(_decoyPortsGrid);
            _decoyPortsGrid.Columns.Add(WidgetTheme.MakeRightAutoCol("PORT", "Port", "Port", 54, 76));
            _decoyPortsGrid.Columns.Add(WidgetTheme.MakeStarCol("SANDBOX PERSONA", "ProtocolPersona", false, 140));
            _decoyPortsGrid.Columns.Add(MakeColoredStatusColumn("STATE", "State", 130, 220));
            _decoyPortsGrid.Columns.Add(WidgetTheme.MakeRightAutoCol("HITS", "TotalHits", "TotalHits", 48, 72));
            _decoyPortsGrid.Columns.Add(WidgetTheme.MakeAutoCol("LAST ATTACKER", "LastAttackerEndpoint", true, 105, 165));
            WidgetTheme.RegisterTableColumnManager(_decoyPortsGrid, "vault.decoy_ports");
            AttachDecoyPortsGridContextMenu();
            SetRow(_decoyPortsGrid, 1);
            portsLayout.Children.Add(_decoyPortsGrid);
            portsCard.Child = portsLayout;
            SetColumn(portsCard, 0);
            bottomSplit.Children.Add(portsCard);

            Border incCard = MakeCompactPanelBorder(new Thickness(0));
            Grid incLayout = new Grid();
            incLayout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            incLayout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Grid incHeaderBar = new Grid { Margin = new Thickness(2, 0, 0, 5) };
            incHeaderBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            incHeaderBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock incHdr = WidgetTheme.MakeSingleLineText(
                "STEALTH BREACH & SANDBOX INCIDENTS (IOCs LOGGED · NO POPUPS)",
                10.8,
                FontWeights.Bold,
                WidgetTheme.BrushCrimsonBright,
                WidgetTheme.FontMono);
            incHdr.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(incHdr, 0);
            incHeaderBar.Children.Add(incHdr);

            StackPanel frozenBar = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(8, 0, 0, 0)
            };
            TextBlock frzLbl = WidgetTheme.MakeSingleLineText(
                "FROZEN:",
                9.8,
                FontWeights.Bold,
                WidgetTheme.BrushAmberBright,
                WidgetTheme.FontMono);
            frzLbl.VerticalAlignment = VerticalAlignment.Center;
            frzLbl.Margin = new Thickness(0, 0, 5, 0);
            frozenBar.Children.Add(frzLbl);

            _frozenProcessesCombo = WidgetTheme.MakeDarkComboBox(
                false,
                "Culprit processes frozen in memory via NtSuspendProcess (PID + StartTime verified)");
            _frozenProcessesCombo.Width = 228;
            _frozenProcessesCombo.MinHeight = 24;
            _frozenProcessesCombo.FontSize = 10.8;
            _frozenProcessesCombo.Margin = new Thickness(0, 0, 5, 0);
            frozenBar.Children.Add(_frozenProcessesCombo);

            _btnResumeFrozenProc = WidgetTheme.MakeTacticalButton(
                "▶ Resume",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(8, 2, 8, 2));
            _btnResumeFrozenProc.FontSize = 10.8;
            _btnResumeFrozenProc.MinHeight = 24;
            _btnResumeFrozenProc.Margin = new Thickness(0, 0, 4, 0);
            _btnResumeFrozenProc.ToolTip = "Resume selected frozen process via NtResumeProcess (Admin + StartTime verified; useful if a false-positive script touched a decoy)";
            _btnResumeFrozenProc.Click += delegate { OnFrozenProcessActionClicked(false); };
            frozenBar.Children.Add(_btnResumeFrozenProc);

            _btnTerminateFrozenProc = WidgetTheme.MakeTacticalButton(
                "⏹ Terminate",
                WidgetTheme.BrushCrimsonBright,
                WidgetTheme.BrushCrimsonDim,
                WidgetTheme.BrushCrimsonBright,
                new Thickness(8, 2, 8, 2));
            _btnTerminateFrozenProc.FontSize = 10.8;
            _btnTerminateFrozenProc.MinHeight = 24;
            _btnTerminateFrozenProc.ToolTip = "Permanently terminate selected frozen culprit process after forensic triage (Admin + StartTime verified)";
            _btnTerminateFrozenProc.Click += delegate { OnFrozenProcessActionClicked(true); };
            _btnTerminateFrozenProc.Margin = new Thickness(0, 0, 6, 0);
            frozenBar.Children.Add(_btnTerminateFrozenProc);

            Button editIncColsBtn = WidgetTheme.MakeEditColumnsButton(
                delegate { return _incidentsGrid; },
                _setFooterNotice,
                new Thickness(7, 2, 7, 2));
            editIncColsBtn.MinHeight = 23;
            editIncColsBtn.FontSize = 10.3;
            frozenBar.Children.Add(editIncColsBtn);

            SetColumn(frozenBar, 1);
            incHeaderBar.Children.Add(frozenBar);

            SetRow(incHeaderBar, 0);
            incLayout.Children.Add(incHeaderBar);

            _incidentsGrid = new DataGrid();
            WidgetTheme.StyleDarkDataGrid(_incidentsGrid);
            _incidentsGrid.Columns.Add(WidgetTheme.MakeAutoCol("TIME", "DisplayTimestamp", true, 115, 160));
            _incidentsGrid.Columns.Add(MakeColoredStatusColumn("SOURCE", "SourceKind", 115, 165));
            _incidentsGrid.Columns.Add(WidgetTheme.MakeAutoCol("CANARY LINK", "MatchedCanaryId", true, 110, 175));
            _incidentsGrid.Columns.Add(WidgetTheme.MakeAutoCol("ACTOR / IP", "AttackerIpOrAccount", true, 115, 170));
            _incidentsGrid.Columns.Add(WidgetTheme.MakeCountryFlagColumn("GEO / ORIGIN", "AttackerGeoSummary", "AttackerGeoSummary", "AttackerGeoSummary", 128, 190, false, true));
            _incidentsGrid.Columns.Add(WidgetTheme.MakeAutoCol("PROCESS / BANNER", "CulpritProcessOrBanner", true, 130, 210));
            _incidentsGrid.Columns.Add(WidgetTheme.MakeStarCol("CAPTURED COMMANDS / ACTION", "CapturedCommandsOrAction", true, 190));
            WidgetTheme.RegisterTableColumnManager(_incidentsGrid, "vault.incidents");
            WidgetTheme.SetGridCopyNoticeHandler(_incidentsGrid, _setFooterNotice);
            AttachIncidentsGridContextMenu();
            SetRow(_incidentsGrid, 1);
            incLayout.Children.Add(_incidentsGrid);
            incCard.Child = incLayout;
            SetColumn(incCard, 2);
            bottomSplit.Children.Add(incCard);

            SetRow(bottomSplit, 2);
            root.Children.Add(bottomSplit);
            return root;
        }

        private DataGridTemplateColumn BuildTripwireRegenerateButtonColumn()
        {
            DataGridTemplateColumn col = new DataGridTemplateColumn
            {
                Header = "ACTION",
                Width = DataGridLength.Auto,
                MinWidth = 104
            };
            FrameworkElementFactory btnFactory = new FrameworkElementFactory(typeof(Button));
            btnFactory.SetValue(Button.ContentProperty, "↻ Regenerate");
            btnFactory.SetValue(Button.PaddingProperty, new Thickness(8, 2, 8, 2));
            btnFactory.SetValue(Button.MarginProperty, new Thickness(4, 2, 4, 2));
            btnFactory.SetValue(Button.FontSizeProperty, 11.0);
            btnFactory.SetValue(Button.FontWeightProperty, FontWeights.SemiBold);
            btnFactory.SetValue(Button.CursorProperty, Cursors.Hand);
            btnFactory.SetValue(Button.ForegroundProperty, WidgetTheme.BrushAmberBright);
            btnFactory.SetValue(Button.BackgroundProperty, WidgetTheme.BrushAmberDim);
            btnFactory.SetValue(Button.BorderBrushProperty, WidgetTheme.BrushAmberBright);
            btnFactory.SetValue(Button.ToolTipProperty, "Rotate decoy filename and regenerate fresh synthetic cert/credentials & SHA-384");
            btnFactory.AddHandler(Button.ClickEvent, new RoutedEventHandler(OnInlineTripwireRegenerateClicked));
            col.CellTemplate = new DataTemplate { VisualTree = btnFactory };
            return col;
        }

        private void OnInlineTripwireRegenerateClicked(object sender, RoutedEventArgs e)
        {
            Button b = sender as Button;
            TripwireDecoyFileRecord rec = b != null ? (b.DataContext as TripwireDecoyFileRecord) : null;
            if (rec != null && _requestRegenerateTripwire != null)
            {
                _requestRegenerateTripwire(rec.SlotId);
            }
        }

        // ============================================================================================
        // SUB-PAGE 2: PASSWORD-ENCRYPTED MALWARE VAULT (DASHBOARD-ONLY PASSWORD + DELETE + PQC ARCHIVE)
        // ============================================================================================

        private Grid BuildEncryptedMalwareVaultSubPage()
        {
            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            // Row 0: Vault Capacity, Quarantine File, PQC Cold-Storage Archive & Zero-Wipe Delete Bar
            Border topBar = MakeCompactPanelBorder(new Thickness(0, 0, 0, 7));
            Grid tg = new Grid();
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _vaultUsageBadge = WidgetTheme.MakeSingleLineText(
                "Encrypted Malware Vault: 0 specimens · 0.0 / 512 MB · AES-256-GCM + PBKDF2-SHA512 (600k) + ML-DSA-87",
                11.4,
                FontWeights.SemiBold,
                WidgetTheme.BrushEmerald,
                WidgetTheme.FontMono);
            SetColumn(_vaultUsageBadge, 0);
            tg.Children.Add(_vaultUsageBadge);

            StackPanel bulkRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _chkPurgeAfterPqcArchive = WidgetTheme.MakeColoredCheckBox(
                "Purge local after verified PQC archive",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushTextSecondary);
            _chkPurgeAfterPqcArchive.IsChecked = true;
            _chkPurgeAfterPqcArchive.FontSize = 11.3;
            _chkPurgeAfterPqcArchive.Margin = new Thickness(0, 0, 12, 0);
            bulkRow.Children.Add(_chkPurgeAfterPqcArchive);

            Button btnQuarantineFile = WidgetTheme.MakeTacticalButton(
                "+ Quarantine File…",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushAmberBright,
                new Thickness(10, 4, 10, 4));
            btnQuarantineFile.FontSize = 11.3;
            btnQuarantineFile.Margin = new Thickness(0, 0, 8, 0);
            btnQuarantineFile.Click += delegate { PromptManualQuarantineFile(); };
            bulkRow.Children.Add(btnQuarantineFile);

            Button btnArchiveAll = WidgetTheme.MakeTacticalButton(
                "📦 Archive All to PQC…",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(9, 4, 9, 4));
            btnArchiveAll.FontSize = 11.2;
            btnArchiveAll.Margin = new Thickness(0, 0, 6, 0);
            btnArchiveAll.ToolTip = "Seal all specimens + metadata into an ML-KEM-1024 + AES-256-GCM + ML-DSA-87 remote archive (.wspc-pqc) to keep local disk usage low";
            btnArchiveAll.Click += delegate { PromptPqcArchiveBundle("ALL"); };
            bulkRow.Children.Add(btnArchiveAll);

            _restoreCrossPcPassBox = new PasswordBox
            {
                Width = 110,
                MinHeight = 25,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(5, 2, 5, 2),
                Margin = new Thickness(0, 0, 5, 0),
                ToolTip = "Optional Cross-PC Recovery Passphrase (leave blank when restoring an archive created on this PC)"
            };
            WidgetTheme.HardenPasswordInput(_restoreCrossPcPassBox, 128);
            bulkRow.Children.Add(_restoreCrossPcPassBox);

            Button btnRestorePqc = WidgetTheme.MakeTacticalButton(
                "📂 Restore PQC Archive…",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(9, 4, 9, 4));
            btnRestorePqc.FontSize = 11.2;
            btnRestorePqc.Margin = new Thickness(0, 0, 6, 0);
            btnRestorePqc.ToolTip = "Restore / load specimens and WhitePapers from a .wspc-pqc cold-storage archive (local PQC key or Cross-PC passphrase)";
            btnRestorePqc.Click += delegate { PromptRestorePqcArchiveBundle(); };
            bulkRow.Children.Add(btnRestorePqc);

            Button btnDeleteAll = WidgetTheme.MakeTacticalButton(
                "🗑 Delete All (Zero-Wipe)",
                WidgetTheme.BrushCrimsonBright,
                WidgetTheme.BrushCrimsonDim,
                WidgetTheme.BrushCrimsonBright,
                new Thickness(10, 4, 10, 4));
            btnDeleteAll.FontSize = 11.3;
            btnDeleteAll.Click += delegate
            {
                if (_requestDeleteSpecimen != null)
                {
                    MaskPasswordReadout();
                    _requestDeleteSpecimen("ALL");
                }
            };
            bulkRow.Children.Add(btnDeleteAll);

            SetColumn(bulkRow, 1);
            tg.Children.Add(bulkRow);
            topBar.Child = tg;
            SetRow(topBar, 0);
            root.Children.Add(topBar);

            // Row 1: Dashboard-Only Unique Decryption Password & Per-Specimen Download / Archive / Delete Strip
            Border pwdBar = MakeCompactPanelBorder(new Thickness(0, 0, 0, 7));
            Grid pg = new Grid();
            pg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            pg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            pg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            pg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _selectedSpecimenLabel = WidgetTheme.MakeSingleLineText(
                "Selected Specimen: (select row) · Dashboard-Only Password:",
                11.3,
                FontWeights.SemiBold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontUi);
            _selectedSpecimenLabel.Margin = new Thickness(0, 0, 8, 0);
            SetColumn(_selectedSpecimenLabel, 0);
            pg.Children.Add(_selectedSpecimenLabel);

            _specimenPasswordReadoutBox = MakeCompactTextBox(230, "••••••••••••••••••••••••");
            _specimenPasswordReadoutBox.IsReadOnly = true;
            _specimenPasswordReadoutBox.Text = "••••••••••••••••••••••••";
            _specimenPasswordReadoutBox.FontFamily = WidgetTheme.FontMono;
            _specimenPasswordReadoutBox.Foreground = WidgetTheme.BrushAmberBright;
            SetColumn(_specimenPasswordReadoutBox, 1);
            pg.Children.Add(_specimenPasswordReadoutBox);

            StackPanel specBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            Button btnReveal = WidgetTheme.MakeTacticalButton(
                "👁 Reveal Password",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushAmberBright,
                new Thickness(9, 4, 9, 4));
            btnReveal.FontSize = 11.2;
            btnReveal.Margin = new Thickness(8, 0, 6, 0);
            btnReveal.ToolTip = "Retrieve unique specimen password strictly from PQC-sealed database (never sent in exports, logs, email, or Discord)";
            btnReveal.Click += delegate { OnRevealSelectedSpecimenPassword(); };
            specBtns.Children.Add(btnReveal);

            Button btnCopyPwd = WidgetTheme.MakeTacticalButton(
                "📋 Copy Password",
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.BrushCardAltBg,
                WidgetTheme.BrushBorderBright,
                new Thickness(9, 4, 9, 4));
            btnCopyPwd.FontSize = 11.2;
            btnCopyPwd.Margin = new Thickness(0, 0, 8, 0);
            btnCopyPwd.Click += delegate { OnCopySelectedSpecimenPassword(); };
            specBtns.Children.Add(btnCopyPwd);

            Button btnDownload = WidgetTheme.MakeTacticalButton(
                "⬇ Download Encrypted",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(9, 4, 9, 4));
            btnDownload.FontSize = 11.2;
            btnDownload.Margin = new Thickness(0, 0, 6, 0);
            btnDownload.ToolTip = "Download password-encrypted .wspc-specimen.enc container (requires dashboard password to decrypt)";
            btnDownload.Click += delegate { OnDownloadSelectedEncryptedSpecimen(); };
            specBtns.Children.Add(btnDownload);

            Button btnArchiveSel = WidgetTheme.MakeTacticalButton(
                "📦 PQC Archive Selected",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(9, 4, 9, 4));
            btnArchiveSel.FontSize = 11.2;
            btnArchiveSel.Margin = new Thickness(0, 0, 6, 0);
            btnArchiveSel.Click += delegate
            {
                MalwareVaultSpecimenRecord sel = _vaultGrid.SelectedItem as MalwareVaultSpecimenRecord;
                if (sel != null) PromptPqcArchiveBundle(sel.SpecimenId);
                else if (_setFooterNotice != null) _setFooterNotice("Select a Malware Vault specimen row first.");
            };
            specBtns.Children.Add(btnArchiveSel);

            Button btnDeleteSel = WidgetTheme.MakeTacticalButton(
                "🗑 Delete",
                WidgetTheme.BrushCrimsonBright,
                WidgetTheme.BrushCrimsonDim,
                WidgetTheme.BrushCrimsonBright,
                new Thickness(9, 4, 9, 4));
            btnDeleteSel.FontSize = 11.2;
            btnDeleteSel.Click += delegate
            {
                MalwareVaultSpecimenRecord sel = _vaultGrid.SelectedItem as MalwareVaultSpecimenRecord;
                if (sel != null && _requestDeleteSpecimen != null)
                {
                    MaskPasswordReadout();
                    _requestDeleteSpecimen(sel.SpecimenId);
                }
                else if (_setFooterNotice != null)
                {
                    _setFooterNotice("Select a Malware Vault specimen row to delete.");
                }
            };
            btnDeleteSel.Margin = new Thickness(0, 0, 6, 0);
            specBtns.Children.Add(btnDeleteSel);

            Button editVaultColsBtn = WidgetTheme.MakeEditColumnsButton(
                delegate { return _vaultGrid; },
                _setFooterNotice,
                new Thickness(8, 3.5, 8, 3.5));
            specBtns.Children.Add(editVaultColsBtn);

            SetColumn(specBtns, 3);
            pg.Children.Add(specBtns);
            pwdBar.Child = pg;
            SetRow(pwdBar, 1);
            root.Children.Add(pwdBar);

            // Row 2: Malware Vault Specimens DataGrid
            _vaultGrid = new DataGrid();
            WidgetTheme.StyleDarkDataGrid(_vaultGrid);
            _vaultGrid.Columns.Add(WidgetTheme.MakeAutoCol("CAPTURED", "DisplayCapturedTime", true, 120, 170));
            _vaultGrid.Columns.Add(WidgetTheme.MakeAutoCol("SPECIMEN ID", "SpecimenId", true, 155, 220));
            _vaultGrid.Columns.Add(WidgetTheme.MakeAutoCol("DEFANGED SPECIMEN", "OriginalFileName", true, 165, 260));
            _vaultGrid.Columns.Add(WidgetTheme.MakeAutoCol("CAPTURE SOURCE", "CaptureSource", false, 120, 175));
            _vaultGrid.Columns.Add(WidgetTheme.MakeRightAutoCol("VAULT SIZE", "SizeSummary", "EncryptedVaultSizeBytes", 82, 115));
            _vaultGrid.Columns.Add(WidgetTheme.MakeAutoCol("SHA-256", "Sha256Short", true, 150, 200));
            _vaultGrid.Columns.Add(WidgetTheme.MakeAutoCol("ENCRYPTION & PQC SUITE", "EncryptionSuite", true, 210, 310));
            _vaultGrid.Columns.Add(WidgetTheme.MakeStarCol("MITRE ATT&CK / PROVENANCE", "MitreTechniques", false, 180));
            WidgetTheme.RegisterTableColumnManager(_vaultGrid, "vault.malware");
            _vaultGrid.SelectionChanged += delegate
            {
                MaskPasswordReadout();
                MalwareVaultSpecimenRecord sel = _vaultGrid.SelectedItem as MalwareVaultSpecimenRecord;
                _selectedSpecimenLabel.Text = sel != null
                    ? ("Selected: " + sel.SpecimenId + " · Dashboard-Only Password:")
                    : "Selected Specimen: (select row) · Dashboard-Only Password:";
            };
            WidgetTheme.SetGridCopyNoticeHandler(_vaultGrid, _setFooterNotice);
            AttachVaultGridContextMenu();

            SetRow(_vaultGrid, 2);
            root.Children.Add(_vaultGrid);
            return root;
        }

        private static void SelectThreatVaultRowOnRightClick(DataGrid grid, MouseButtonEventArgs e)
        {
            if (grid == null || e == null) return;
            DependencyObject dep = e.OriginalSource as DependencyObject;
            while (dep != null && !(dep is DataGridRow)) dep = VisualTreeHelper.GetParent(dep);
            DataGridRow dgr = dep as DataGridRow;
            if (dgr != null && dgr.Item != null) grid.SelectedItem = dgr.Item;
        }

        private void AttachBaselineGridContextMenu()
        {
            if (_baselineGrid == null) return;
            _baselineGrid.MouseDoubleClick += delegate(object s, MouseButtonEventArgs e)
            {
                if (ForensicContextMenuBuilder.IsInteractiveButtonOrColumnHeader(e.OriginalSource as DependencyObject)) return;
                BaselineArtifactRecord row = _baselineGrid.SelectedItem as BaselineArtifactRecord;
                IForensicContextHost host = ForensicContextMenuBuilder.ResolveHost(_baselineGrid);
                if (row != null && host != null)
                {
                    host.PivotToNetworkTrafficForensics(0, row.Name ?? "", row.PathOrLocation ?? "", row.Name ?? "", Window.GetWindow(this));
                }
            };
            _baselineGrid.MouseRightButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                SelectThreatVaultRowOnRightClick(_baselineGrid, e);
                BaselineArtifactRecord row = _baselineGrid.SelectedItem as BaselineArtifactRecord;
                if (row == null) return;

                ForensicContextTarget target = new ForensicContextTarget
                {
                    HeaderTitle = (row.Name ?? "Baseline Artifact") + " · " + (row.Status ?? "VERIFIED"),
                    HeaderSubtitle = "SYSTEM & BOOT BASELINE · " + (row.Category ?? "ARTIFACT"),
                    ProcessOrServiceName = row.Name,
                    ExecutablePath = row.PathOrLocation,
                    FilterToken = row.Name,
                    ModalOwnerWindow = Window.GetWindow(this)
                };

                ContextMenu cm = ForensicContextMenuBuilder.CreateUniversalMenu(_baselineGrid, target, delegate(ContextMenu m)
                {
                    m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("BASELINE HASHES & LOCATION"));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Full SHA-384 Digest", WidgetTheme.BrushCyan, !string.IsNullOrEmpty(row.Sha384Hex), delegate
                    {
                        Clipboard.SetText(row.Sha384Hex ?? "");
                        if (_setFooterNotice != null) _setFooterNotice("Copied SHA-384 digest for " + row.Name + ".");
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Path / Registry / Sector Location", WidgetTheme.BrushTextPrimary, !string.IsNullOrEmpty(row.PathOrLocation), delegate
                    {
                        Clipboard.SetText(row.PathOrLocation ?? "");
                        if (_setFooterNotice != null) _setFooterNotice("Copied location -> " + row.PathOrLocation);
                    }));
                });

                cm.PlacementTarget = _baselineGrid;
                cm.Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
        }

        private void AttachTripwireGridContextMenu()
        {
            if (_tripwireGrid == null) return;
            _tripwireGrid.MouseRightButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                SelectThreatVaultRowOnRightClick(_tripwireGrid, e);
                TripwireDecoyFileRecord row = _tripwireGrid.SelectedItem as TripwireDecoyFileRecord;
                if (row == null) return;

                string actor = (!string.IsNullOrEmpty(row.LastTrippedActor) && row.LastTrippedActor != "—") ? row.LastTrippedActor : "";
                ForensicContextTarget target = new ForensicContextTarget
                {
                    HeaderTitle = (row.FileName ?? "Trip Wire Decoy") + " (" + (row.ProfileOwner ?? "Profile") + ")",
                    HeaderSubtitle = string.Format("STEALTH TRIP WIRE · {0} · {1}", row.Status ?? "INTACT", row.CanaryId ?? "CANARY"),
                    ProcessOrServiceName = actor,
                    FilterToken = !string.IsNullOrEmpty(actor) ? actor : row.FileName,
                    ModalOwnerWindow = Window.GetWindow(this)
                };

                ContextMenu cm = ForensicContextMenuBuilder.CreateUniversalMenu(_tripwireGrid, target, delegate(ContextMenu m)
                {
                    m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("TRIP WIRE DECOY ACTIONS"));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📂 Open Decoy Folder in Explorer", WidgetTheme.BrushCyan, !string.IsNullOrEmpty(row.DirectoryPath), delegate
                    {
                        WidgetTheme.OpenDirectoryInExplorerSafe(row.DirectoryPath);
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("↻ Regenerate This Trip Wire Decoy", WidgetTheme.BrushAmberBright, _requestRegenerateTripwire != null, delegate
                    {
                        if (_requestRegenerateTripwire != null) _requestRegenerateTripwire(row.SlotId);
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Decoy Path, Canary ID & SHA-384", WidgetTheme.BrushTextPrimary, true, delegate
                    {
                        Clipboard.SetText(string.Format("{0} | Canary={1} ({2}) | SHA384={3} | Status={4}", row.FullPath, row.CanaryId, row.CanaryUsername, row.Sha384Hex, row.Status));
                        if (_setFooterNotice != null) _setFooterNotice("Copied Trip Wire decoy metadata to clipboard.");
                    }));
                });

                cm.PlacementTarget = _tripwireGrid;
                cm.Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
        }

        private void AttachDecoyPortsGridContextMenu()
        {
            if (_decoyPortsGrid == null) return;
            _decoyPortsGrid.MouseRightButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                SelectThreatVaultRowOnRightClick(_decoyPortsGrid, e);
                DecoyPortListenerStatus row = _decoyPortsGrid.SelectedItem as DecoyPortListenerStatus;
                if (row == null) return;

                string attIp;
                int attPort;
                ForensicContextMenuBuilder.ExtractCleanIpAndPort(row.LastAttackerEndpoint, row.Port, out attIp, out attPort);

                ForensicContextTarget target = new ForensicContextTarget
                {
                    HeaderTitle = "Decoy Port " + row.Port + " · " + (row.ProtocolPersona ?? "Sandbox"),
                    HeaderSubtitle = string.Format("ISOLATED SANDBOX · {0:N0} Hits · Last: {1}", row.TotalHits, row.LastAttackerEndpoint ?? "—"),
                    RemoteIp = attIp,
                    RemotePort = row.Port,
                    FilterToken = !string.IsNullOrEmpty(attIp) ? attIp : row.Port.ToString(),
                    ModalOwnerWindow = Window.GetWindow(this)
                };

                ContextMenu cm = ForensicContextMenuBuilder.CreateUniversalMenu(_decoyPortsGrid, target, delegate(ContextMenu m)
                {
                    m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("DECOY PORT CLIPBOARD"));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Decoy Trap Status & Last Attacker", WidgetTheme.BrushTextPrimary, true, delegate
                    {
                        Clipboard.SetText(string.Format("Port {0} ({1}) | {2} | Hits={3} | LastAttacker={4}", row.Port, row.ProtocolPersona, row.State, row.TotalHits, row.LastAttackerEndpoint));
                        if (_setFooterNotice != null) _setFooterNotice("Copied decoy port status to clipboard.");
                    }));
                });

                cm.PlacementTarget = _decoyPortsGrid;
                cm.Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
        }

        private void AttachIncidentsGridContextMenu()
        {
            if (_incidentsGrid == null) return;
            _incidentsGrid.MouseDoubleClick += delegate(object s, MouseButtonEventArgs e)
            {
                if (ForensicContextMenuBuilder.IsInteractiveButtonOrColumnHeader(e.OriginalSource as DependencyObject)) return;
                DeceptionIncidentEventRecord row = _incidentsGrid.SelectedItem as DeceptionIncidentEventRecord;
                IForensicContextHost host = ForensicContextMenuBuilder.ResolveHost(_incidentsGrid);
                if (row != null && host != null)
                {
                    host.PivotToNetworkTrafficForensics(row.CulpritPid, row.CulpritProcessOrBanner ?? "", "", row.AttackerIpOrAccount ?? "", Window.GetWindow(this));
                }
            };
            _incidentsGrid.MouseRightButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                SelectThreatVaultRowOnRightClick(_incidentsGrid, e);
                DeceptionIncidentEventRecord row = _incidentsGrid.SelectedItem as DeceptionIncidentEventRecord;
                if (row == null) return;

                string attIp;
                int attPort;
                ForensicContextMenuBuilder.ExtractCleanIpAndPort(row.AttackerIpOrAccount, 0, out attIp, out attPort);

                ForensicContextTarget target = new ForensicContextTarget
                {
                    HeaderTitle = (row.SourceKind ?? "Breach Incident") + " · " + (row.AttackerIpOrAccount ?? "Actor"),
                    HeaderSubtitle = string.Format("STEALTH INCIDENT · {0} · Canary {1}", row.Severity ?? "CRITICAL", row.MatchedCanaryId ?? "—"),
                    Pid = row.CulpritPid,
                    ProcessOrServiceName = (row.CulpritProcessOrBanner != null && row.CulpritProcessOrBanner != "—") ? row.CulpritProcessOrBanner : "",
                    RemoteIp = attIp,
                    RemotePort = attPort,
                    FilterToken = !string.IsNullOrEmpty(attIp) ? attIp : row.CulpritProcessOrBanner,
                    ModalOwnerWindow = Window.GetWindow(this)
                };

                ContextMenu cm = ForensicContextMenuBuilder.CreateUniversalMenu(_incidentsGrid, target, delegate(ContextMenu m)
                {
                    m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("INCIDENT & WHITEPAPER"));
                    if (!string.IsNullOrEmpty(row.LinkedWhitePaperId))
                    {
                        m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📄 Open Linked 5W1H Threat WhitePaper", WidgetTheme.BrushEmerald, true, delegate
                        {
                            SwitchSubPage(3);
                        }));
                    }
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Full Incident & Captured Commands", WidgetTheme.BrushTextPrimary, true, delegate
                    {
                        Clipboard.SetText(string.Format("{0} | {1} [{2}] | Target={3} | Canary={4} | Actor={5} ({6}) | Process={7} | Commands={8}",
                            row.DisplayTimestamp, row.SourceKind, row.Severity, row.TargetArtifact, row.MatchedCanaryId,
                            row.AttackerIpOrAccount, row.AttackerGeoSummary, row.CulpritProcessOrBanner, row.CapturedCommandsOrAction));
                        if (_setFooterNotice != null) _setFooterNotice("Copied breach incident forensic record to clipboard.");
                    }));
                });

                cm.PlacementTarget = _incidentsGrid;
                cm.Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
        }

        private void AttachVaultGridContextMenu()
        {
            if (_vaultGrid == null) return;
            _vaultGrid.MouseRightButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                SelectThreatVaultRowOnRightClick(_vaultGrid, e);
                MalwareVaultSpecimenRecord row = _vaultGrid.SelectedItem as MalwareVaultSpecimenRecord;
                if (row == null) return;

                ForensicContextTarget target = new ForensicContextTarget
                {
                    HeaderTitle = (row.SpecimenId ?? "Quarantined Specimen") + " · " + (row.OriginalFileName ?? ""),
                    HeaderSubtitle = "ENCRYPTED MALWARE VAULT · " + (row.CaptureSource ?? "QUARANTINE"),
                    ProcessOrServiceName = row.OriginalFileName,
                    FilterToken = row.OriginalFileName,
                    ModalOwnerWindow = Window.GetWindow(this)
                };

                ContextMenu cm = ForensicContextMenuBuilder.CreateUniversalMenu(_vaultGrid, target, delegate(ContextMenu m)
                {
                    m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("SPECIMEN HASH & PROVENANCE"));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Specimen SHA-256 Digest", WidgetTheme.BrushCyan, !string.IsNullOrEmpty(row.Sha256Hex), delegate
                    {
                        Clipboard.SetText(row.Sha256Hex ?? "");
                        if (_setFooterNotice != null) _setFooterNotice("Copied specimen SHA-256 -> " + row.Sha256Hex);
                    }));
                });

                cm.PlacementTarget = _vaultGrid;
                cm.Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
        }

        // ============================================================================================
        // SUB-PAGE 3: 5W1H THREAT INTELLIGENCE WHITEPAPER & IOC REPORTS
        // ============================================================================================

        private Grid BuildWhitePaperAndIocsSubPage()
        {
            Grid root = new Grid();
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.0, GridUnitType.Star) });
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.38, GridUnitType.Star) });

            // Left: WhitePaper Ledger Table
            Border leftCard = MakeCompactPanelBorder(new Thickness(0));
            Grid lg = new Grid();
            lg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            lg.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Grid lHdr = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            lHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            lHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock lTitle = WidgetTheme.MakeSingleLineText(
                "5W1H THREAT WHITEPAPERS & IOC LEDGER",
                11.3,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            SetColumn(lTitle, 0);
            lHdr.Children.Add(lTitle);

            StackPanel wpHdrBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Button btnExportWp = WidgetTheme.MakeTacticalButton(
                "⬇ Export WhitePaper (.md)…",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(10, 4, 10, 4));
            btnExportWp.FontSize = 11.2;
            btnExportWp.Margin = new Thickness(0, 0, 6, 0);
            btnExportWp.Click += delegate { OnExportSelectedWhitePaper(); };
            wpHdrBtns.Children.Add(btnExportWp);

            Button editWpColsBtn = WidgetTheme.MakeEditColumnsButton(
                delegate { return _whitePaperGrid; },
                _setFooterNotice,
                new Thickness(8, 3.5, 8, 3.5));
            wpHdrBtns.Children.Add(editWpColsBtn);

            SetColumn(wpHdrBtns, 1);
            lHdr.Children.Add(wpHdrBtns);

            SetRow(lHdr, 0);
            lg.Children.Add(lHdr);

            _whitePaperGrid = new DataGrid();
            WidgetTheme.StyleDarkDataGrid(_whitePaperGrid);
            _whitePaperGrid.Columns.Add(WidgetTheme.MakeAutoCol("GENERATED", "DisplayGeneratedTime", true, 115, 160));
            _whitePaperGrid.Columns.Add(WidgetTheme.MakeAutoCol("REPORT ID", "ReportId", true, 130, 185));
            _whitePaperGrid.Columns.Add(WidgetTheme.MakeStarCol("INCIDENT WHITEPAPER TITLE", "Title", false, 180));
            _whitePaperGrid.Columns.Add(WidgetTheme.MakeAutoCol("PQC SIGNATURE", "PqcSignatureBadge", true, 145, 220));
            WidgetTheme.RegisterTableColumnManager(_whitePaperGrid, "vault.whitepapers");
            _whitePaperGrid.SelectionChanged += delegate { SyncSelectedWhitePaperReader(); };
            SetRow(_whitePaperGrid, 1);
            lg.Children.Add(_whitePaperGrid);

            leftCard.Child = lg;
            SetColumn(leftCard, 0);
            root.Children.Add(leftCard);

            // Right: Full 5W1H WhitePaper Document & Chain-of-Custody Reader
            Border rightCard = MakeCompactPanelBorder(new Thickness(0));
            Grid rg = new Grid();
            rg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            rg.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Grid rHdr = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            rHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            rHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel rTitleStack = new StackPanel { Orientation = Orientation.Vertical };
            _wpTitleText = WidgetTheme.MakeSingleLineText(
                "WHO · WHAT · WHERE · WHEN · WHY · HOW — Threat Intelligence Write-Up",
                12.0,
                FontWeights.Bold,
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.FontUi);
            _wpChainHashText = WidgetTheme.MakeSingleLineText(
                "Select a WhitePaper report on the left (generated automatically whenever a Trip Wire, Decoy Port Sandbox, or Baseline drift occurs).",
                10.5,
                FontWeights.Normal,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            rTitleStack.Children.Add(_wpTitleText);
            rTitleStack.Children.Add(_wpChainHashText);
            SetColumn(rTitleStack, 0);
            rHdr.Children.Add(rTitleStack);

            Button btnCopyWp = WidgetTheme.MakeTacticalButton(
                "📋 Copy Markdown",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(10, 4, 10, 4));
            btnCopyWp.FontSize = 11.2;
            btnCopyWp.Click += delegate
            {
                if (!string.IsNullOrEmpty(_wpMarkdownReaderBox.Text))
                {
                    WidgetTheme.TrySetClipboardTextSafe(_wpMarkdownReaderBox.Text);
                    if (_setFooterNotice != null) _setFooterNotice("Copied 5W1H Threat WhitePaper Markdown to clipboard.");
                }
            };
            SetColumn(btnCopyWp, 1);
            rHdr.Children.Add(btnCopyWp);

            SetRow(rHdr, 0);
            rg.Children.Add(rHdr);

            _wpMarkdownReaderBox = new TextBox
            {
                IsReadOnly = true,
                AcceptsReturn = true,
                TextWrapping = TextWrapping.Wrap,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 8, 10, 8),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.4,
                Text = "No intrusion or deception WhitePapers generated yet.\r\n\r\n" +
                       "When an adversary touches a Trip Wire decoy file, interacts with an isolated Inbound Decoy Port Sandbox, " +
                       "or modifies a baselined system binary/bootsector outside TrustedInstaller servicing, WinSecurePC automatically:\r\n" +
                       "  1. Captures & seals dropped payloads into the Password-Encrypted Malware Vault (password kept strictly in PQC DB).\r\n" +
                       "  2. Logs all remote IPs/domains as IOCs without auto-blocking legitimate cloud/CDN relays.\r\n" +
                       "  3. Produces a PQC-signed Who, What, Where, When, Why & How (5W1H) WhitePaper ready for publication."
            };
            SetRow(_wpMarkdownReaderBox, 1);
            rg.Children.Add(_wpMarkdownReaderBox);

            rightCard.Child = rg;
            SetColumn(rightCard, 2);
            root.Children.Add(rightCard);
            return root;
        }

        private Grid BuildHoneypotSandboxSubPage()
        {
            _sandboxMonitor = new HoneypotSandboxMonitorControl(
                _ownerWindow,
                _baseDir,
                false,
                _requestRefreshOverview,
                delegate { SwitchSubPage(3); },
                _setFooterNotice);
            return _sandboxMonitor;
        }

        public HoneypotSandboxWindow OpenPopoutSandboxWindow()
        {
            return _sandboxMonitor != null ? _sandboxMonitor.OpenPopoutSandboxWindow() : null;
        }

        public void ClosePopoutSandboxIfOpen()
        {
            if (_sandboxMonitor != null) _sandboxMonitor.ClosePopoutIfOpen();
        }

        // ============================================================================================
        // DATA BINDING & ACTIONS
        // ============================================================================================

        public void ApplyOverviewReport(ThreatVaultOverviewReport rep)
        {
            if (rep == null) return;
            _currentReport = rep;

            if (_topStatusBadgeText != null)
            {
                _topStatusBadgeText.Text = rep.StatusHeadline ?? ("v" + AppConstants.Version + " Threat Vault Ready");
                _topStatusBadgeText.Foreground = rep.StealthAlertActive ? WidgetTheme.BrushAmberBright : WidgetTheme.BrushEmerald;
            }

            SystemBaselineSummary bs = rep.BaselineSummary ?? new SystemBaselineSummary();
            BootChainIntegritySummary bc = bs.BootChain ?? new BootChainIntegritySummary();

            _kpiCpuRamText.Text = string.Format("{0:0.0}% CPU · {1:0.0} / {2:0.0} GB",
                bs.BaselineIdleCpuPct,
                bs.BaselineMemoryUsedMb / 1024.0,
                Math.Max(1.0, bs.BaselineMemoryTotalMb) / 1024.0);
            _kpiProcsSvcsText.Text = string.Format("{0} Procs · {1} Svcs", bs.StartupProcessesCount, bs.RunningServicesCount);
            _kpiFilesPersistText.Text = string.Format("{0} Files · {1} Persist", bs.HashedSystemFilesCount, bs.PersistenceEntriesCount);
            _kpiUpdatesTamperText.Text = string.Format("{0} OS Upd · {1} Drift", bs.VerifiedOsUpdatesCount, bs.TamperDriftAlertsCount);
            _kpiUpdatesTamperText.Foreground = bs.TamperDriftAlertsCount > 0 ? WidgetTheme.BrushCrimsonBright : WidgetTheme.BrushEmerald;

            _kpiBootVerdictText.Text = string.Format("{0} ({1})", bc.OverallVerdict, bc.BootMode);
            _kpiBootVerdictText.Foreground = string.Equals(bc.OverallVerdict, "TAMPER_ALERT", StringComparison.OrdinalIgnoreCase)
                ? WidgetTheme.BrushCrimsonBright
                : WidgetTheme.BrushEmerald;

            _bootDetailLineText.Text = string.Format(
                "Boot Chain [{0}] · SecureBoot={1} · MBR={2} · GPT={3} · VBR={4} · EFI={5} · {6}",
                bc.OverallVerdict,
                bc.SecureBootState,
                ShortHash(bc.PhysicalDrive0MbrSha384),
                ShortHash(bc.GptHeaderSha384),
                ShortHash(bc.PartitionVbrSha384),
                ShortHash(bc.EfiBootMgrSha384),
                bs.PqcSignatureBadge);

            RefreshBaselineGridFilter();

            // Trip Wires & Port Traps
            List<TripwireDecoyFileRecord> tw = rep.TripwireFiles ?? new List<TripwireDecoyFileRecord>();
            int trippedCnt = 0;
            for (int i = 0; i < tw.Count; i++)
            {
                if (tw[i].Status == "TRIPPED" || tw[i].Status == "MISSING_TAMPER") trippedCnt++;
            }
            _tripwireSummaryBadge.Text = string.Format(
                "Multi-Profile Trip Wires: {0} files across {1} profiles ({2} tripped) · Read Audit (4663): {3}",
                tw.Count,
                Math.Max(1, rep.ProtectedProfilesCount),
                trippedCnt,
                string.IsNullOrEmpty(rep.FileSystemAudit4663Status) ? "NOT_ENABLED" : rep.FileSystemAudit4663Status);
            _tripwireSummaryBadge.Foreground = trippedCnt > 0
                ? WidgetTheme.BrushCrimsonBright
                : (rep.FileSystemAudit4663Enabled ? WidgetTheme.BrushEmerald : WidgetTheme.BrushAmberBright);

            if (_portsFirewallHeaderText != null)
            {
                _portsFirewallHeaderText.Text = "ISOLATED DECOY PORT SANDBOXES · FW: " +
                    (string.IsNullOrEmpty(rep.DecoyFirewallRuleStatus) ? "INACTIVE" : rep.DecoyFirewallRuleStatus);
            }

            _tripwireGrid.ItemsSource = tw;
            _decoyPortsGrid.ItemsSource = rep.DecoyPorts ?? new List<DecoyPortListenerStatus>();
            _incidentsGrid.ItemsSource = rep.Incidents ?? new List<DeceptionIncidentEventRecord>();

            if (_frozenProcessesCombo != null)
            {
                List<FrozenCulpritProcessRecord> frz = rep.FrozenProcesses ?? new List<FrozenCulpritProcessRecord>();
                int prevPid = (_frozenProcessesCombo.SelectedItem as FrozenCulpritProcessRecord) != null
                    ? ((FrozenCulpritProcessRecord)_frozenProcessesCombo.SelectedItem).Pid
                    : 0;
                if (frz.Count > 0)
                {
                    _frozenProcessesCombo.ItemsSource = frz;
                    _frozenProcessesCombo.IsEnabled = true;
                    int selIdx = 0;
                    for (int i = 0; i < frz.Count; i++)
                    {
                        if (frz[i].Pid == prevPid) { selIdx = i; break; }
                    }
                    _frozenProcessesCombo.SelectedIndex = selIdx;
                    if (_btnResumeFrozenProc != null) _btnResumeFrozenProc.IsEnabled = true;
                    if (_btnTerminateFrozenProc != null) _btnTerminateFrozenProc.IsEnabled = true;
                }
                else
                {
                    List<FrozenCulpritProcessRecord> emptyPlaceholder = new List<FrozenCulpritProcessRecord>
                    {
                        new FrozenCulpritProcessRecord { Pid = 0, ProcessName = "None (0 frozen)" }
                    };
                    _frozenProcessesCombo.ItemsSource = emptyPlaceholder;
                    _frozenProcessesCombo.SelectedIndex = 0;
                    _frozenProcessesCombo.IsEnabled = false;
                    if (_btnResumeFrozenProc != null) _btnResumeFrozenProc.IsEnabled = false;
                    if (_btnTerminateFrozenProc != null) _btnTerminateFrozenProc.IsEnabled = false;
                }
            }

            // Malware Vault
            List<MalwareVaultSpecimenRecord> specs = rep.VaultSpecimens ?? new List<MalwareVaultSpecimenRecord>();
            string prevSelSpecId = (_vaultGrid.SelectedItem as MalwareVaultSpecimenRecord) != null
                ? ((MalwareVaultSpecimenRecord)_vaultGrid.SelectedItem).SpecimenId
                : "";
            _vaultUsageBadge.Text = string.Format(
                "Encrypted Malware Vault: {0} specimen(s) · {1:0.00} / {2:0.0} MB · Unique Password Stored Only in PQC DB",
                specs.Count,
                rep.VaultUsedBytes / (1024.0 * 1024.0),
                Math.Max(1L, rep.VaultMaxBytes) / (1024.0 * 1024.0));
            _vaultGrid.ItemsSource = specs;
            if (!string.IsNullOrEmpty(prevSelSpecId))
            {
                for (int i = 0; i < specs.Count; i++)
                {
                    if (specs[i].SpecimenId == prevSelSpecId)
                    {
                        _vaultGrid.SelectedIndex = i;
                        break;
                    }
                }
            }

            // WhitePapers
            List<ThreatWhitePaperReportRecord> wps = rep.WhitePapers ?? new List<ThreatWhitePaperReportRecord>();
            string prevWpId = (_whitePaperGrid.SelectedItem as ThreatWhitePaperReportRecord) != null
                ? ((ThreatWhitePaperReportRecord)_whitePaperGrid.SelectedItem).ReportId
                : "";
            _whitePaperGrid.ItemsSource = wps;
            if (wps.Count > 0)
            {
                int targetIdx = 0;
                for (int i = 0; i < wps.Count; i++)
                {
                    if (wps[i].ReportId == prevWpId) { targetIdx = i; break; }
                }
                _whitePaperGrid.SelectedIndex = targetIdx;
                SyncSelectedWhitePaperReader();
            }

            if (_sandboxMonitor != null)
            {
                _sandboxMonitor.ApplyOverviewReport(rep);
            }
        }

        private void RefreshBaselineGridFilter()
        {
            if (_currentReport == null || _currentReport.BaselineArtifacts == null) return;
            string q = (_baselineFilterBox != null ? _baselineFilterBox.Text : "").Trim();
            if (string.IsNullOrEmpty(q))
            {
                _baselineGrid.ItemsSource = _currentReport.BaselineArtifacts;
                return;
            }
            List<BaselineArtifactRecord> filtered = new List<BaselineArtifactRecord>();
            for (int i = 0; i < _currentReport.BaselineArtifacts.Count; i++)
            {
                BaselineArtifactRecord r = _currentReport.BaselineArtifacts[i];
                if (ContainsIgnoreCase(r.Name, q) ||
                    ContainsIgnoreCase(r.Category, q) ||
                    ContainsIgnoreCase(r.PathOrLocation, q) ||
                    ContainsIgnoreCase(r.SignerSummary, q) ||
                    ContainsIgnoreCase(r.Status, q) ||
                    ContainsIgnoreCase(r.Sha384Hex, q))
                {
                    filtered.Add(r);
                }
            }
            _baselineGrid.ItemsSource = filtered;
        }

        private void SyncSelectedWhitePaperReader()
        {
            ThreatWhitePaperReportRecord wp = _whitePaperGrid.SelectedItem as ThreatWhitePaperReportRecord;
            if (wp == null) return;
            _wpTitleText.Text = wp.Title;
            _wpChainHashText.Text = wp.PqcSignatureBadge + " · MITRE: " + wp.MitreMatrixLine;
            _wpMarkdownReaderBox.Text = wp.FullMarkdownBody ?? "";
        }

        private void MaskPasswordReadout()
        {
            _revealedPlainPassword = "";
            _revealedSpecimenId = "";
            if (_specimenPasswordReadoutBox != null)
            {
                _specimenPasswordReadoutBox.Text = "••••••••••••••••••••••••";
            }
        }

        private void OnRevealSelectedSpecimenPassword()
        {
            MalwareVaultSpecimenRecord sel = _vaultGrid.SelectedItem as MalwareVaultSpecimenRecord;
            if (sel == null)
            {
                if (_setFooterNotice != null) _setFooterNotice("Select a Malware Vault specimen row first.");
                return;
            }
            if (_revealedSpecimenId == sel.SpecimenId && !string.IsNullOrEmpty(_revealedPlainPassword))
            {
                MaskPasswordReadout();
                return;
            }
            if (_requestRevealSpecimenPassword != null)
            {
                string targetId = sel.SpecimenId;
                _requestRevealSpecimenPassword(targetId, delegate(string pwd)
                {
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (!string.IsNullOrEmpty(pwd))
                        {
                            _revealedSpecimenId = targetId;
                            _revealedPlainPassword = pwd;
                            _specimenPasswordReadoutBox.Text = pwd;
                        }
                    }));
                });
            }
        }

        private void OnCopySelectedSpecimenPassword()
        {
            MalwareVaultSpecimenRecord sel = _vaultGrid.SelectedItem as MalwareVaultSpecimenRecord;
            if (sel == null)
            {
                if (_setFooterNotice != null) _setFooterNotice("Select a Malware Vault specimen row first.");
                return;
            }
            if (_revealedSpecimenId == sel.SpecimenId && !string.IsNullOrEmpty(_revealedPlainPassword))
            {
                WidgetTheme.TrySetClipboardTextSafe(_revealedPlainPassword);
                if (_setFooterNotice != null) _setFooterNotice("Copied unique decryption password for " + sel.SpecimenId + " to clipboard.");
                return;
            }
            if (_requestRevealSpecimenPassword != null)
            {
                string targetId = sel.SpecimenId;
                _requestRevealSpecimenPassword(targetId, delegate(string pwd)
                {
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (!string.IsNullOrEmpty(pwd))
                        {
                            WidgetTheme.TrySetClipboardTextSafe(pwd);
                            if (_setFooterNotice != null) _setFooterNotice("Copied unique decryption password for " + targetId + " to clipboard.");
                        }
                    }));
                });
            }
        }

        private void OnDownloadSelectedEncryptedSpecimen()
        {
            MalwareVaultSpecimenRecord sel = _vaultGrid.SelectedItem as MalwareVaultSpecimenRecord;
            if (sel == null)
            {
                if (_setFooterNotice != null) _setFooterNotice("Select a Malware Vault specimen row to download.");
                return;
            }
            string folder = WidgetTheme.PromptForScreenshotSaveFolder(_ownerWindow, Path.Combine(_baseDir, "exports"));
            if (!string.IsNullOrEmpty(folder) && _requestExportSpecimen != null)
            {
                _requestExportSpecimen(sel.SpecimenId, folder);
            }
        }

        private void PromptPqcArchiveBundle(string specimenIdOrAll)
        {
            string folder = WidgetTheme.PromptForScreenshotSaveFolder(_ownerWindow, Path.Combine(_baseDir, "archives"));
            if (!string.IsNullOrEmpty(folder) && _requestArchivePqcBundle != null)
            {
                bool purgeLocal = _chkPurgeAfterPqcArchive != null && _chkPurgeAfterPqcArchive.IsChecked == true;
                MaskPasswordReadout();
                _requestArchivePqcBundle(specimenIdOrAll, folder, purgeLocal);
            }
        }

        private void PromptRestorePqcArchiveBundle()
        {
            OpenFileDialog dlg = new OpenFileDialog
            {
                Title = "Select WinSecurePC PQC Encrypted Threat Archive (.wspc-pqc) to Restore",
                CheckFileExists = true,
                Filter = "WinSecurePC PQC Archives (*.wspc-pqc)|*.wspc-pqc|All Files (*.*)|*.*"
            };
            if (dlg.ShowDialog(_ownerWindow) == true && !string.IsNullOrEmpty(dlg.FileName))
            {
                if (_requestRestorePqcBundle != null)
                {
                    string pass = _restoreCrossPcPassBox != null ? (_restoreCrossPcPassBox.Password ?? "").Trim() : "";
                    if (_restoreCrossPcPassBox != null) _restoreCrossPcPassBox.Password = "";
                    _requestRestorePqcBundle(dlg.FileName, pass);
                }
            }
        }

        private void PromptManualQuarantineFile()
        {
            OpenFileDialog dlg = new OpenFileDialog
            {
                Title = "Select Suspicious Binary or Tool to Password-Encrypt into Threat Vault",
                CheckFileExists = true,
                Filter = "All Files (*.*)|*.*"
            };
            if (dlg.ShowDialog(_ownerWindow) == true && !string.IsNullOrEmpty(dlg.FileName))
            {
                if (_requestQuarantineFile != null) _requestQuarantineFile(dlg.FileName);
            }
        }

        private void OnExportSelectedWhitePaper()
        {
            ThreatWhitePaperReportRecord wp = _whitePaperGrid.SelectedItem as ThreatWhitePaperReportRecord;
            if (wp == null)
            {
                if (_setFooterNotice != null) _setFooterNotice("Select a WhitePaper report row first.");
                return;
            }
            string folder = WidgetTheme.PromptForScreenshotSaveFolder(_ownerWindow, Path.Combine(_baseDir, "reports"));
            if (!string.IsNullOrEmpty(folder) && _requestExportWhitePaper != null)
            {
                _requestExportWhitePaper(wp.ReportId, folder);
            }
        }

        private void OnFrozenProcessActionClicked(bool terminateInsteadOfResume)
        {
            FrozenCulpritProcessRecord sel = _frozenProcessesCombo != null
                ? (_frozenProcessesCombo.SelectedItem as FrozenCulpritProcessRecord)
                : null;
            if (sel == null || sel.Pid <= 4)
            {
                if (_setFooterNotice != null) _setFooterNotice("No frozen culprit process is currently active.");
                return;
            }
            if (_requestFrozenProcessAction != null)
            {
                _requestFrozenProcessAction(sel.Pid, terminateInsteadOfResume);
            }
        }

        // ============================================================================================
        // COMPACT THEME-MATCHED UI BUILDER HELPERS
        // ============================================================================================

        private static Border MakeCompactPanelBorder(Thickness margin)
        {
            return new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 7, 10, 7),
                Margin = margin
            };
        }

        private static Border MakeCompactKpiCell(int colIdx, string caption, out TextBlock valueOut, Brush valueBrush)
        {
            Border b = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(9, 5, 9, 5),
                Margin = new Thickness(colIdx == 0 ? 0 : 6, 0, 0, 0)
            };
            StackPanel sp = new StackPanel { Orientation = Orientation.Vertical };
            TextBlock cap = WidgetTheme.MakeSingleLineText(caption, 9.6, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
            valueOut = WidgetTheme.MakeSingleLineText("—", 12.2, FontWeights.Bold, valueBrush, WidgetTheme.FontMono);
            valueOut.Margin = new Thickness(0, 2, 0, 0);
            sp.Children.Add(cap);
            sp.Children.Add(valueOut);
            b.Child = sp;
            SetColumn(b, colIdx);
            return b;
        }

        private static TextBox MakeCompactTextBox(double width, string tooltip)
        {
            TextBox tb = new TextBox
            {
                Width = width,
                MinHeight = 27,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(7, 4, 7, 4),
                VerticalContentAlignment = VerticalAlignment.Center,
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.6,
                ToolTip = tooltip
            };
            WidgetTheme.HardenTextInput(tb, 260);
            return tb;
        }

        private static DataGridTextColumn MakeColoredStatusColumn(string header, string path, double minW, double maxW)
        {
            Style st = new Style(typeof(TextBlock));
            st.Setters.Add(new Setter(TextBlock.TextWrappingProperty, TextWrapping.NoWrap));
            st.Setters.Add(new Setter(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis));
            st.Setters.Add(new Setter(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center));
            st.Setters.Add(new Setter(TextBlock.PaddingProperty, new Thickness(6, 2, 6, 2)));
            st.Setters.Add(new Setter(TextBlock.FontFamilyProperty, WidgetTheme.FontMono));
            st.Setters.Add(new Setter(TextBlock.FontSizeProperty, 11.2));
            st.Setters.Add(new Setter(TextBlock.FontWeightProperty, FontWeights.Bold));
            st.Setters.Add(new Setter(TextBlock.ForegroundProperty, new Binding(path) { Converter = ThreatStatusBadgeConverter.Instance }));

            return new DataGridTextColumn
            {
                Header = header,
                Binding = new Binding(path),
                SortMemberPath = path,
                CanUserSort = true,
                CanUserResize = true,
                Width = DataGridLength.Auto,
                MinWidth = minW,
                MaxWidth = double.PositiveInfinity,
                ElementStyle = st
            };
        }

        private static string ShortHash(string h)
        {
            if (string.IsNullOrEmpty(h)) return "—";
            if (h.StartsWith("UNVERIFIED", StringComparison.OrdinalIgnoreCase)) return "ELEV_REQ";
            return h.Length > 12 ? (h.Substring(0, 12) + "…") : h;
        }

        private static bool ContainsIgnoreCase(string hay, string needle)
        {
            if (string.IsNullOrEmpty(hay) || string.IsNullOrEmpty(needle)) return false;
            return hay.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0;
        }
    }
}
