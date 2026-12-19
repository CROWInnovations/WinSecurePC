using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    public sealed class LlmDecisionBadgeForegroundConverter : IValueConverter
    {
        public static readonly LlmDecisionBadgeForegroundConverter Instance = new LlmDecisionBadgeForegroundConverter();

        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            string s = (value as string ?? "").Trim().ToUpperInvariant();
            if (s.Contains("BLOCK") || s.Contains("KILL") || s.Contains("STOP") || s.Contains("FORGED") || s.Contains("CRITICAL"))
            {
                return WidgetTheme.BrushCrimsonBright;
            }
            if (s.Contains("SUSPICIOUS") || s.Contains("HIGH") || s.Contains("MEDIUM") || s.Contains("LOGGED"))
            {
                return WidgetTheme.BrushAmberBright;
            }
            if (s.Contains("ALLOW") || s.Contains("VERIFIED") || s.Contains("CLEAN"))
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
    /// Dedicated Multi-Agent Defensive Forensics LLM Workspace:
    /// - Sub-Page 0: Director & 4 Specialist Sub-Agents status deck, Executive Assessment & Binary Catalog/Signature/VT table
    /// - Sub-Page 1: Traffic & Threat Decisions Ledger with 1-click Operator Allow / Block / Ignore / Unignore overrides
    /// - Sub-Page 2: Interactive Forensic Discovery Map & Report (powered by ForensicsWorkspaceControl mapping canvas)
    /// </summary>
    public sealed class LlmWorkspaceControl : Grid
    {
        private sealed class AgentCardUiRefs
        {
            public Border CardBorder;
            public Border StatePill;
            public TextBlock StateText;
            public TextBlock ThreatText;
            public TextBlock MetricsText;
            public TextBlock SummaryText;
        }

        private readonly Window _ownerWindow;
        private readonly string _baseDir;
        private readonly Action<string> _requestSetMode; // "Start", "Stop", "Auto"
        private readonly Action<int, string, string, string, string> _requestTargetedAnalysis;
        private readonly Action<LlmDecisionRecord, string> _requestDecisionOverride; // "ALLOW", "BLOCK", "IGNORE", "UNIGNORE"
        private Action<IList<LlmDecisionRecord>, string> _requestBatchDecisionOverride;
        private readonly Action _requestRefreshOverview;
        private readonly Action<int, string, string> _pivotToProcessForensics;
        private readonly Action<string> _setFooterNotice;

        private Button[] _subTabBtns;
        private Border _subNavBarBorder;
        private CheckBox _chkEnableAiAvatar;
        private Action<bool> _onAiAvatarToggled;
        private Grid[] _subPages;
        private Border[] _subPageBorders;
        private int _activeSubPageIndex;

        // Top Sub-Nav Status & Controls
        private Border _modePillBorder;
        private TextBlock _modePillText;
        private TextBlock _providerModelBadge;

        // Sub-Page 0: Director & Sub-Agents
        private TextBox _focusTargetBox;
        private TextBox _focusQuestionBox;
        private readonly Dictionary<string, AgentCardUiRefs> _agentCards = new Dictionary<string, AgentCardUiRefs>(StringComparer.OrdinalIgnoreCase);
        private TextBlock _execHeadlineText;
        private TextBox _execNarrativeBox;
        private DataGrid _binaryAuditGrid;
        private TextBlock _binaryAuditCountBadge;

        // Sub-Page 1: Traffic & Threat Decisions (Allow / Block / Ignore)
        private Border _decisionSubSubBannerBorder;
        private Border _decisionSubSubStageBorder;
        private Button[] _decisionFilterBtns;
        private string _activeDecisionFilter = "ALL";
        private static readonly string[] DecisionFilterCodes = new string[] { "ALL", "BLOCKED", "SUSPICIOUS", "ALLOWED", "PROCESS_BINARY" };
        private TextBox _decisionSearchBox;
        private CheckBox _chkShowIgnored;
        private TextBlock _decisionsCountBadge;
        private DataGrid _decisionsGrid;
        private Border _decisionsTopActionStrip;
        private TextBlock _decisionsCheckedCountBadge;
        private readonly HashSet<string> _checkedDecisionIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Sub-Page 2: Forensic Discovery Map & Report
        private ComboBox _mapSelectorCombo;
        private TextBlock _mapSummaryText;
        private ForensicsWorkspaceControl _discoveryMapCanvas;
        private bool _suppressMapComboEvent;

        private LlmOverviewReport _currentOverview;

        public int ActiveSubPageIndex
        {
            get { return _activeSubPageIndex; }
        }

        public DataGrid ActivePrimaryGrid
        {
            get
            {
                if (_activeSubPageIndex == 1) return _decisionsGrid;
                if (_activeSubPageIndex == 0) return _binaryAuditGrid;
                return _discoveryMapCanvas != null ? _discoveryMapCanvas.PrimaryGrid : null;
            }
        }

        public ForensicsWorkspaceControl DiscoveryMapWorkspace
        {
            get { return _discoveryMapCanvas; }
        }

        public DataGrid DecisionsGrid
        {
            get { return _decisionsGrid; }
        }

        public Border DecisionsTopActionStrip
        {
            get { return _decisionsTopActionStrip; }
        }

        public void SetBatchDecisionOverrideHandler(Action<IList<LlmDecisionRecord>, string> handler)
        {
            _requestBatchDecisionOverride = handler;
        }

        public void CheckAllDecisionRows()
        {
            SetAllVisibleDecisionRowsChecked(true);
        }

        public void ClearAllDecisionRows()
        {
            _checkedDecisionIds.Clear();
            SetAllVisibleDecisionRowsChecked(false);
        }

        public LlmWorkspaceControl(
            Window ownerWindow,
            string baseDir,
            Action<string> requestSetMode,
            Action<int, string, string, string, string> requestTargetedAnalysis,
            Action<LlmDecisionRecord, string> requestDecisionOverride,
            Action requestRefreshOverview,
            Action<int, string, string> pivotToProcessForensics,
            Action<string> setFooterNotice)
        {
            _ownerWindow = ownerWindow;
            _baseDir = string.IsNullOrEmpty(baseDir) ? AppDomain.CurrentDomain.BaseDirectory : baseDir;
            _requestSetMode = requestSetMode;
            _requestTargetedAnalysis = requestTargetedAnalysis;
            _requestDecisionOverride = requestDecisionOverride;
            _requestRefreshOverview = requestRefreshOverview;
            _pivotToProcessForensics = pivotToProcessForensics;
            _setFooterNotice = setFooterNotice;

            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            BuildTopSubNavigationAndControlHeader();
            BuildSubPagesHost();
            SwitchSubPage(0);

            UserDisplaySettings.SettingsChanged += delegate
            {
                Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Background, new Action(delegate
                {
                    SwitchSubPage(_activeSubPageIndex);
                    if (_decisionsGrid != null) _decisionsGrid.Items.Refresh();
                    if (_binaryAuditGrid != null) _binaryAuditGrid.Items.Refresh();
                }));
            };
        }

        private void BuildTopSubNavigationAndControlHeader()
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

            // Left: 3 Sleek Underlined Sub-Page Tabs (0px vertical shift)
            StackPanel subTabs = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Bottom };
            string[] titles = new string[]
            {
                "◈  Director & Sub-Agents",
                "⛨  Traffic & Threat Decisions",
                "🗺  Forensic Discovery Map"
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
                b.FontSize = 12.2;
                b.Click += delegate { SwitchSubPage(captured); };
                _subTabBtns[i] = b;
                subTabs.Children.Add(b);
            }
            SetColumn(subTabs, 0);
            g.Children.Add(subTabs);

            // Center: Provider & Live Mode Telemetry Pill
            StackPanel centerInfo = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Center,
                Margin = new Thickness(12, 0, 12, 4)
            };

            _modePillText = WidgetTheme.MakeSingleLineText("● READY · AUTO", 10.2, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            _modePillBorder = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2, 8, 2),
                Margin = new Thickness(0, 0, 8, 0),
                Child = _modePillText
            };
            centerInfo.Children.Add(_modePillBorder);

            _providerModelBadge = WidgetTheme.MakeSingleLineText(
                "Local · 127.0.0.1:11434",
                10.6,
                FontWeights.SemiBold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            _providerModelBadge.VerticalAlignment = VerticalAlignment.Center;
            Border providerPill = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2, 8, 2),
                Child = _providerModelBadge
            };
            centerInfo.Children.Add(providerPill);
            SetColumn(centerInfo, 1);
            g.Children.Add(centerInfo);

            // Right: AI Avatar Toggle (Disabled by Default, ENTERPRISE Only) + Compact Refresh Action
            StackPanel ctrlRow = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 0, 4)
            };

            _chkEnableAiAvatar = WidgetTheme.MakeColoredCheckBox(
                "AI Avatar",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushSoftWhite);
            _chkEnableAiAvatar.IsChecked = false;
            _chkEnableAiAvatar.Margin = new Thickness(0, 0, 10, 0);
            _chkEnableAiAvatar.VerticalAlignment = VerticalAlignment.Center;
            _chkEnableAiAvatar.ToolTip = "Display the live Matrix AI Analyst Avatar dock on the right side of the dashboard (ENTERPRISE only; disabled by default)";
            _chkEnableAiAvatar.Click += delegate
            {
                if (_onAiAvatarToggled != null)
                {
                    _onAiAvatarToggled(_chkEnableAiAvatar.IsChecked == true);
                }
            };
            ctrlRow.Children.Add(_chkEnableAiAvatar);

            Button refreshBtn = WidgetTheme.MakeTacticalButton("↻", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(0));
            refreshBtn.Width = 28;
            refreshBtn.MinWidth = 28;
            refreshBtn.MinHeight = 26;
            refreshBtn.ToolTip = "Refresh LLM Director & Sub-Agent status";
            refreshBtn.Click += delegate { if (_requestRefreshOverview != null) _requestRefreshOverview(); };
            ctrlRow.Children.Add(refreshBtn);

            SetColumn(ctrlRow, 2);
            g.Children.Add(ctrlRow);

            bar.Child = g;
            SetRow(bar, 0);
            Children.Add(bar);
        }

        public Button[] SubTabButtons { get { return _subTabBtns; } }
        public Button[] DecisionFilterButtons { get { return _decisionFilterBtns; } }
        public string ActiveDecisionFilterSurfaceKey
        {
            get
            {
                int idx = Array.IndexOf(DecisionFilterCodes, _activeDecisionFilter);
                return SurfaceColorCatalog.GetLlmDecisionSubSubSurfaceKey(idx >= 0 ? idx : 0);
            }
        }

        public Action OnSubPageChanged { get; set; }

        public void ConfigureAiAvatarToggleHandler(Action<bool> onAiAvatarToggled)
        {
            _onAiAvatarToggled = onAiAvatarToggled;
        }

        public bool IsAiAvatarChecked
        {
            get { return _chkEnableAiAvatar != null && _chkEnableAiAvatar.IsChecked == true; }
        }

        public void SetAiAvatarChecked(bool enabled, bool notify)
        {
            if (_chkEnableAiAvatar != null)
            {
                _chkEnableAiAvatar.IsChecked = enabled;
            }
            if (notify && _onAiAvatarToggled != null)
            {
                _onAiAvatarToggled(enabled);
            }
        }

        private void BuildSubPagesHost()
        {
            Grid stage = new Grid();
            _subPages = new Grid[]
            {
                BuildDirectorAndSubAgentsSubPage(),
                BuildTrafficAndThreatDecisionsSubPage(),
                BuildDiscoveryMapSubPage()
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
                SurfaceThemePalette.ApplyShadedSurfaceToContainer(wrap, wrap, SurfaceColorCatalog.GetLlmSubTabSurfaceKey(i));
                _subPageBorders[i] = wrap;
                stage.Children.Add(wrap);
            }
            SetRow(stage, 1);
            Children.Add(stage);
        }

        public void SwitchSubPage(int subIndex)
        {
            if (subIndex < 0 || subIndex >= _subPages.Length) subIndex = 0;
            _activeSubPageIndex = subIndex;

            if (_subNavBarBorder != null)
            {
                SurfaceThemePalette.ApplyTabBannerStrip(_subNavBarBorder, "banner.sub_tabs");
            }

            for (int i = 0; i < _subPages.Length; i++)
            {
                bool active = (i == subIndex);
                _subPages[i].Visibility = active ? Visibility.Visible : Visibility.Collapsed;
                string subKey = SurfaceColorCatalog.GetLlmSubTabSurfaceKey(i);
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
            SyncDecisionCategoryButtons();
            if (OnSubPageChanged != null) OnSubPageChanged();
        }

        // =====================================================================
        // SUB-PAGE 0: DIRECTOR & 4 SPECIALIST SUB-AGENTS + BINARY TRUST AUDIT
        // =====================================================================
        private Grid BuildDirectorAndSubAgentsSubPage()
        {
            Grid page = new Grid();
            page.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 0: On-demand Target / Question Bar
            page.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 1: 5 Sleek Agent Cards
            page.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // 2: Split Briefing + Binary Table

            // Row 0: On-Demand LLM Forensic Investigation Bar
            Border askBar = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 7, 12, 7),
                Margin = new Thickness(0, 0, 0, 8)
            };
            Grid askGrid = new Grid();
            askGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            askGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(230) });
            askGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            askGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            askGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock tLbl = WidgetTheme.MakeSingleLineText("Target (PID / Service / IP / Domain):", 11.0, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            tLbl.Margin = new Thickness(0, 0, 7, 0);
            SetColumn(tLbl, 0);
            askGrid.Children.Add(tLbl);

            _focusTargetBox = MakeInputBox("e.g. PhoneSvc, svchost.exe, 10336, or 198.51.100.42");
            _focusTargetBox.Margin = new Thickness(0, 0, 10, 0);
            SetColumn(_focusTargetBox, 1);
            askGrid.Children.Add(_focusTargetBox);

            TextBlock qLbl = WidgetTheme.MakeSingleLineText("Forensic Focus / Question:", 11.0, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            qLbl.Margin = new Thickness(0, 0, 7, 0);
            SetColumn(qLbl, 2);
            askGrid.Children.Add(qLbl);

            _focusQuestionBox = MakeInputBox("Optional focus prompt (e.g. Verify hosted DLL catalog signature, network connections, and why this service started)");
            _focusQuestionBox.Margin = new Thickness(0, 0, 10, 0);
            _focusQuestionBox.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Enter)
                {
                    e.Handled = true;
                    TriggerManualFocusAnalysis();
                }
            };
            SetColumn(_focusQuestionBox, 3);
            askGrid.Children.Add(_focusQuestionBox);

            Button runFocusBtn = WidgetTheme.MakeTacticalButton("🤖 Analyze Target & Build Map", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(12, 4, 12, 4));
            runFocusBtn.MinHeight = 28;
            runFocusBtn.Click += delegate { TriggerManualFocusAnalysis(); };
            SetColumn(runFocusBtn, 4);
            askGrid.Children.Add(runFocusBtn);

            askBar.Child = askGrid;
            SetRow(askBar, 0);
            page.Children.Add(askBar);

            // Row 1: 5 Sleek Content-Fitted Multi-Agent Status Cards
            Grid agentsRow = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            for (int c = 0; c < 5; c++)
            {
                agentsRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            }

            AddAgentStatusCard(agentsRow, 0, "director", "1. Forensics Director", "Orchestrator & Safety Gate", WidgetTheme.BrushEmerald, new Thickness(0, 0, 7, 0));
            AddAgentStatusCard(agentsRow, 1, "sub_web", "2. Web & External Traffic", "TLS · DNS · Non-FVEY · C2", WidgetTheme.BrushCyan, new Thickness(0, 0, 7, 0));
            AddAgentStatusCard(agentsRow, 2, "sub_proc", "3. Services & Processes", "SCM · Triggers · PID/PPID", WidgetTheme.BrushAmberBright, new Thickness(0, 0, 7, 0));
            AddAgentStatusCard(agentsRow, 3, "sub_binary", "4. Binary Hash & Signatures", "MS .cat SHA-256 · Root · VT", WidgetTheme.BrushEmerald, new Thickness(0, 0, 7, 0));
            AddAgentStatusCard(agentsRow, 4, "sub_lan", "5. Local IP & Port Traffic", "LAN Peers · Listening Ports", WidgetTheme.BrushSlateGreyBright, new Thickness(0));

            SetRow(agentsRow, 1);
            page.Children.Add(agentsRow);

            // Row 2: Split Executive Director Assessment (Left) + Binary Catalog/Signature/VT Table (Right)
            Grid split = new Grid();
            split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.92, GridUnitType.Star) });
            split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.48, GridUnitType.Star) });

            // Left Card: Director Executive Briefing
            Border execCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 10, 12, 10)
            };
            Grid execGrid = new Grid();
            execGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            execGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            execGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            _execHeadlineText = WidgetTheme.MakeSingleLineText(
                "DEFENSIVE FORENSICS DIRECTOR BRIEFING",
                10.8,
                FontWeights.Bold,
                WidgetTheme.BrushEmerald,
                WidgetTheme.FontMono);
            _execHeadlineText.Margin = new Thickness(0, 0, 0, 7);
            SetRow(_execHeadlineText, 0);
            execGrid.Children.Add(_execHeadlineText);

            _execNarrativeBox = new TextBox
            {
                IsReadOnly = true,
                TextWrapping = TextWrapping.Wrap,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 8, 10, 8),
                FontFamily = WidgetTheme.FontUi,
                FontSize = 12.2,
                Text = "Click Start or Auto (or enter a specific service, PID, IP, or domain above) to run the Director & 4 Specialist Sub-Agents."
            };
            SetRow(_execNarrativeBox, 1);
            execGrid.Children.Add(_execNarrativeBox);

            StackPanel execFooter = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 8, 0, 0) };
            Button openMapBtn = WidgetTheme.MakeTacticalButton("🗺 Open Forensic Discovery Map ↗", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(11, 4, 11, 4));
            openMapBtn.MinHeight = 28;
            openMapBtn.Margin = new Thickness(0, 0, 6, 0);
            openMapBtn.Click += delegate { SwitchSubPage(2); };
            execFooter.Children.Add(openMapBtn);

            Button openDecBtn = WidgetTheme.MakeTacticalButton("⛨ View Decisions (Allow / Block)", WidgetTheme.BrushAmberBright, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(11, 4, 11, 4));
            openDecBtn.MinHeight = 28;
            openDecBtn.Click += delegate { SwitchSubPage(1); };
            execFooter.Children.Add(openDecBtn);

            SetRow(execFooter, 2);
            execGrid.Children.Add(execFooter);
            execCard.Child = execGrid;
            SetColumn(execCard, 0);
            split.Children.Add(execCard);

            // Right Card: Binary Catalog SHA-256, Anti-Cloning Root CA & VirusTotal Verification Table
            Border binCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 10, 12, 10)
            };
            Grid binGrid = new Grid();
            binGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            binGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Grid binHdr = new Grid { Margin = new Thickness(0, 0, 0, 7) };
            binHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            binHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock binTitle = WidgetTheme.MakeSingleLineText(
                "MICROSOFT CATALOG SHA-256, ANTI-FORGERY SIGNATURE & VIRUSTOTAL VERIFICATION",
                10.6,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            SetColumn(binTitle, 0);
            binHdr.Children.Add(binTitle);

            StackPanel binRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _binaryAuditCountBadge = WidgetTheme.MakeSingleLineText("0 Binaries Verified", 10.2, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            _binaryAuditCountBadge.Margin = new Thickness(0, 0, 8, 0);
            binRight.Children.Add(_binaryAuditCountBadge);

            Button editBinColsBtn = WidgetTheme.MakeEditColumnsButton(
                delegate { return _binaryAuditGrid; },
                _setFooterNotice,
                new Thickness(7, 2, 7, 2));
            editBinColsBtn.MinHeight = 22;
            editBinColsBtn.FontSize = 10.4;
            binRight.Children.Add(editBinColsBtn);

            SetColumn(binRight, 1);
            binHdr.Children.Add(binRight);
            SetRow(binHdr, 0);
            binGrid.Children.Add(binHdr);

            _binaryAuditGrid = new DataGrid { BorderThickness = new Thickness(1) };
            WidgetTheme.StyleDarkDataGrid(_binaryAuditGrid);
            _binaryAuditGrid.Columns.Add(WidgetTheme.MakeAutoCol("Time", "DisplayTime", true, 72, 115));
            _binaryAuditGrid.Columns.Add(WidgetTheme.MakeAutoCol("Process / Service", "ProcessAndPidDisplay", false, 130, 230));
            _binaryAuditGrid.Columns.Add(MakeColoredVerdictColumn("Verdict", "OverallVerdict", 115, 170));
            _binaryAuditGrid.Columns.Add(WidgetTheme.MakeAutoCol("Microsoft Catalog (.cat)", "CatalogStatus", false, 150, 250));
            _binaryAuditGrid.Columns.Add(WidgetTheme.MakeAutoCol("Signature & Root Pin", "SignatureAndRootStatus", false, 150, 260));
            _binaryAuditGrid.Columns.Add(WidgetTheme.MakeAutoCol("VirusTotal", "VirusTotalStatus", false, 135, 230));
            _binaryAuditGrid.Columns.Add(WidgetTheme.MakeAutoCol("Loaded DLLs", "LoadedModulesStatus", false, 155, 280));
            _binaryAuditGrid.Columns.Add(WidgetTheme.MakeStarCol("Binary Path", "FilePath", true, 160));
            WidgetTheme.RegisterTableColumnManager(_binaryAuditGrid, "llm.binary_audit");

            _binaryAuditGrid.MouseDoubleClick += delegate
            {
                LlmBinaryVerificationRow row = _binaryAuditGrid.SelectedItem as LlmBinaryVerificationRow;
                if (row != null && _pivotToProcessForensics != null)
                {
                    _pivotToProcessForensics(row.Pid, row.ProcessName, row.FilePath);
                }
            };
            AttachBinaryGridContextMenu();

            SetRow(_binaryAuditGrid, 1);
            binGrid.Children.Add(_binaryAuditGrid);
            binCard.Child = binGrid;
            SetColumn(binCard, 2);
            split.Children.Add(binCard);

            SetRow(split, 2);
            page.Children.Add(split);
            return page;
        }

        private void AddAgentStatusCard(Grid host, int col, string agentId, string title, string subtitle, Brush accent, Thickness margin)
        {
            Border card = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 8, 10, 8),
                Margin = margin
            };

            StackPanel sp = new StackPanel();
            Grid top = new Grid { Margin = new Thickness(0, 0, 0, 3) };
            top.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            top.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock titleTb = WidgetTheme.MakeSingleLineText(title, 11.4, FontWeights.Bold, accent, WidgetTheme.FontUi);
            SetColumn(titleTb, 0);
            top.Children.Add(titleTb);

            TextBlock stateTb = WidgetTheme.MakeSingleLineText("IDLE", 9.3, FontWeights.Bold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            Border statePill = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(5, 1, 5, 1),
                Margin = new Thickness(6, 0, 0, 0),
                Child = stateTb
            };
            SetColumn(statePill, 1);
            top.Children.Add(statePill);
            sp.Children.Add(top);

            sp.Children.Add(WidgetTheme.MakeSingleLineText(subtitle, 9.8, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono));

            Grid mid = new Grid { Margin = new Thickness(0, 4, 0, 3) };
            mid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            mid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            TextBlock threatTb = WidgetTheme.MakeSingleLineText("Threat: UNRATED", 10.2, FontWeights.Bold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            SetColumn(threatTb, 0);
            mid.Children.Add(threatTb);

            TextBlock metricsTb = WidgetTheme.MakeSingleLineText("0 findings", 10.0, FontWeights.SemiBold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
            metricsTb.HorizontalAlignment = HorizontalAlignment.Right;
            SetColumn(metricsTb, 1);
            mid.Children.Add(metricsTb);
            sp.Children.Add(mid);

            TextBlock summaryTb = new TextBlock
            {
                Text = "Standing by.",
                Foreground = WidgetTheme.BrushTextPrimary,
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.8,
                TextWrapping = TextWrapping.Wrap,
                MaxHeight = 34,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            sp.Children.Add(summaryTb);

            card.Child = sp;
            SetColumn(card, col);
            host.Children.Add(card);

            _agentCards[agentId] = new AgentCardUiRefs
            {
                CardBorder = card,
                StatePill = statePill,
                StateText = stateTb,
                ThreatText = threatTb,
                MetricsText = metricsTb,
                SummaryText = summaryTb
            };
        }

        // =====================================================================
        // SUB-PAGE 1: TRAFFIC & THREAT DECISIONS (ALLOW / BLOCK / IGNORE)
        // =====================================================================
        private Grid BuildTrafficAndThreatDecisionsSubPage()
        {
            Grid page = new Grid();
            page.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            page.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Border filterBar = new Border
            {
                BorderThickness = new Thickness(1.5, 1.5, 1.5, 0),
                CornerRadius = new CornerRadius(6, 6, 0, 0),
                Padding = new Thickness(10, 4, 10, 0),
                Margin = new Thickness(0)
            };
            _decisionSubSubBannerBorder = filterBar;
            SurfaceThemePalette.ApplyTabBannerStrip(filterBar, "banner.subsub_tabs");

            Grid fg = new Grid();
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel catStrip = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Bottom };
            string[] catLabels = new string[]
            {
                "All Decisions",
                "Blocked",
                "Suspicious",
                "Allowed",
                "Binaries"
            };
            _decisionFilterBtns = new Button[catLabels.Length];
            for (int i = 0; i < catLabels.Length; i++)
            {
                int capIdx = i;
                Button b = WidgetTheme.MakeCardDeckTabButton(
                    catLabels[i],
                    WidgetTheme.BrushTextSecondary,
                    Brushes.Transparent,
                    Brushes.Transparent,
                    new Thickness(10, 4, 10, 4));
                b.FontSize = 11.4;
                b.Click += delegate
                {
                    _activeDecisionFilter = DecisionFilterCodes[capIdx];
                    SyncDecisionCategoryButtons();
                    RebindDecisionsGrid();
                    if (OnSubPageChanged != null) OnSubPageChanged();
                };
                _decisionFilterBtns[i] = b;
                catStrip.Children.Add(b);
            }
            SetColumn(catStrip, 0);
            fg.Children.Add(catStrip);

            StackPanel searchWrap = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(14, 0, 12, 0)
            };
            searchWrap.Children.Add(WidgetTheme.MakeSingleLineText("Filter: ", 10.8, FontWeights.Bold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi));
            _decisionSearchBox = MakeInputBox("Search IP, domain, service, binary, or evidence...");
            _decisionSearchBox.Width = 245;
            _decisionSearchBox.TextChanged += delegate { RebindDecisionsGrid(); };
            searchWrap.Children.Add(_decisionSearchBox);
            SetColumn(searchWrap, 1);
            fg.Children.Add(searchWrap);

            _chkShowIgnored = WidgetTheme.MakeColoredCheckBox(
                "Show Ignored (0)",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushTextPrimary);
            _chkShowIgnored.VerticalAlignment = VerticalAlignment.Center;
            _chkShowIgnored.Margin = new Thickness(0, 0, 14, 0);
            _chkShowIgnored.Click += delegate { RebindDecisionsGrid(); };
            SetColumn(_chkShowIgnored, 2);
            fg.Children.Add(_chkShowIgnored);

            StackPanel decRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _decisionsCountBadge = WidgetTheme.MakeSingleLineText("0 Decisions", 10.4, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            Border countPill = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2, 8, 2),
                Margin = new Thickness(0, 0, 7, 3),
                VerticalAlignment = VerticalAlignment.Center,
                Child = _decisionsCountBadge
            };
            decRight.Children.Add(countPill);

            Button editDecColsBtn = WidgetTheme.MakeEditColumnsButton(
                delegate { return _decisionsGrid; },
                _setFooterNotice,
                new Thickness(8, 2.5, 8, 2.5));
            editDecColsBtn.MinHeight = 23;
            editDecColsBtn.Margin = new Thickness(0, 0, 0, 3);
            decRight.Children.Add(editDecColsBtn);

            SetColumn(decRight, 3);
            fg.Children.Add(decRight);

            filterBar.Child = fg;
            SetRow(filterBar, 0);
            page.Children.Add(filterBar);

            _decisionsGrid = new DataGrid();
            WidgetTheme.StyleDarkDataGrid(_decisionsGrid);
            _decisionsGrid.Columns.Add(WidgetTheme.BuildRowSelectionCheckBoxColumn(OnDecisionRowCheckToggled));
            _decisionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Time", "DisplayDateTime", true, 128, 175));
            _decisionsGrid.Columns.Add(MakeColoredVerdictColumn("LLM / User Verdict", "Decision", 118, 165));
            _decisionsGrid.Columns.Add(MakeColoredVerdictColumn("Severity", "Severity", 76, 108));
            _decisionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Area", "Category", false, 112, 160));
            _decisionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Process / Service", "ProcessServiceDisplay", false, 130, 230));
            _decisionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Target (IP / Domain / Binary)", "TargetDisplay", true, 175, 340));
            _decisionsGrid.Columns.Add(WidgetTheme.MakeInfraCol("Registration (WHOIS)", "DomainRegistrationSummary", "DomainInfraTooltip", 136, 215));
            _decisionsGrid.Columns.Add(WidgetTheme.MakeInfraCol("Auth DNS (NS)", "AuthoritativeDnsSummary", "DomainInfraTooltip", 142, 230));
            _decisionsGrid.Columns.Add(WidgetTheme.MakeInfraCol("Web Hosting & CDN", "WebHostingSummary", "DomainInfraTooltip", 160, 265));
            _decisionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("Action Taken", "ActionTaken", false, 185, 330));
            _decisionsGrid.Columns.Add(WidgetTheme.MakeStarCol("Forensic Evidence & Verification", "EvidenceSummary", false, 200));
            WidgetTheme.RegisterTableColumnManager(_decisionsGrid, "llm.decisions");
            AttachDecisionsGridContextMenu();

            Button btnDecAllow = WidgetTheme.MakeTacticalButton(
                "✓ Allow",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(10, 2.5, 10, 2.5));
            btnDecAllow.ToolTip = "ALLOW checked (or selected) IP/domain targets in WinSecurePC Firewall & override any LLM block";
            btnDecAllow.Click += delegate { ExecuteCentralizedDecisionAction("ALLOW"); };

            Button btnDecBlock = WidgetTheme.MakeTacticalButton(
                "⛔ Block",
                WidgetTheme.BrushCrimsonBright,
                WidgetTheme.BrushCrimsonDim,
                WidgetTheme.BrushCrimson,
                new Thickness(10, 2.5, 10, 2.5));
            btnDecBlock.ToolTip = "BLOCK checked (or selected) IP/domain targets immediately in Kernel WFP & Windows Firewall";
            btnDecBlock.Click += delegate { ExecuteCentralizedDecisionAction("BLOCK"); };

            Button btnDecIgnore = WidgetTheme.MakeTacticalButton(
                "🔇 Ignore / Unignore",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushAmber,
                new Thickness(10, 2.5, 10, 2.5));
            btnDecIgnore.ToolTip = "Ignore or unignore repeating LLM suspicious notifications for checked (or selected) rows";
            btnDecIgnore.Click += delegate { ExecuteCentralizedDecisionAction("TOGGLE_IGNORE"); };

            Button btnDecMap = WidgetTheme.MakeTacticalButton(
                "🗺 Map ↗",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(10, 2.5, 10, 2.5));
            btnDecMap.ToolTip = "Open Forensic Discovery Map & Report for the checked (or selected) finding";
            btnDecMap.Click += delegate { ExecuteCentralizedDecisionOpenMap(); };

            _decisionsTopActionStrip = WidgetTheme.BuildLockedCenteredTableActionStrip(
                delegate { CheckAllDecisionRows(); },
                delegate { ClearAllDecisionRows(); },
                out _decisionsCheckedCountBadge,
                btnDecAllow,
                btnDecBlock,
                btnDecIgnore,
                btnDecMap);
            _decisionsTopActionStrip.Margin = new Thickness(2, 3, 2, 4);

            Grid decStageLayout = new Grid();
            decStageLayout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            decStageLayout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            SetRow(_decisionsTopActionStrip, 0);
            decStageLayout.Children.Add(_decisionsTopActionStrip);
            SetRow(_decisionsGrid, 1);
            decStageLayout.Children.Add(_decisionsGrid);

            _decisionSubSubStageBorder = new Border
            {
                CornerRadius = new CornerRadius(0, 0, 6, 6),
                BorderThickness = new Thickness(1.7),
                Padding = new Thickness(2),
                Child = decStageLayout
            };
            SyncDecisionCategoryButtons();
            SetRow(_decisionSubSubStageBorder, 1);
            page.Children.Add(_decisionSubSubStageBorder);
            return page;
        }

        private void OnDecisionRowCheckToggled(object rowObj, bool isChecked)
        {
            LlmDecisionRecord rec = rowObj as LlmDecisionRecord;
            if (rec == null) return;
            rec.IsRowChecked = isChecked;
            string key = GetDecisionStableKey(rec);
            if (!string.IsNullOrEmpty(key))
            {
                if (isChecked) _checkedDecisionIds.Add(key);
                else _checkedDecisionIds.Remove(key);
            }
            UpdateDecisionsCheckedCountBadge();
        }

        private static string GetDecisionStableKey(LlmDecisionRecord rec)
        {
            if (rec == null) return "";
            if (!string.IsNullOrEmpty(rec.Id)) return rec.Id;
            return (rec.TimestampUtcIso ?? "") + "|" + (rec.TargetDisplay ?? "") + "|" + (rec.Decision ?? "");
        }

        private void SetAllVisibleDecisionRowsChecked(bool isChecked)
        {
            if (_decisionsGrid != null && _decisionsGrid.Items != null)
            {
                for (int i = 0; i < _decisionsGrid.Items.Count; i++)
                {
                    LlmDecisionRecord rec = _decisionsGrid.Items[i] as LlmDecisionRecord;
                    if (rec == null) continue;
                    rec.IsRowChecked = isChecked;
                    string key = GetDecisionStableKey(rec);
                    if (!string.IsNullOrEmpty(key))
                    {
                        if (isChecked) _checkedDecisionIds.Add(key);
                        else _checkedDecisionIds.Remove(key);
                    }
                }
            }
            UpdateDecisionsCheckedCountBadge();
        }

        private void UpdateDecisionsCheckedCountBadge()
        {
            if (_decisionsCheckedCountBadge == null) return;
            int cnt = 0;
            if (_decisionsGrid != null && _decisionsGrid.Items != null)
            {
                for (int i = 0; i < _decisionsGrid.Items.Count; i++)
                {
                    LlmDecisionRecord rec = _decisionsGrid.Items[i] as LlmDecisionRecord;
                    if (rec != null && rec.IsRowChecked) cnt++;
                }
            }
            _decisionsCheckedCountBadge.Text = cnt.ToString(CultureInfo.InvariantCulture) + " checked";
            _decisionsCheckedCountBadge.Foreground = cnt > 0 ? WidgetTheme.BrushCyan : WidgetTheme.BrushTextMuted;
        }

        private List<LlmDecisionRecord> CollectTargetDecisionRows()
        {
            List<LlmDecisionRecord> targets = new List<LlmDecisionRecord>();
            if (_decisionsGrid != null && _decisionsGrid.Items != null)
            {
                for (int i = 0; i < _decisionsGrid.Items.Count; i++)
                {
                    LlmDecisionRecord rec = _decisionsGrid.Items[i] as LlmDecisionRecord;
                    if (rec != null && rec.IsRowChecked) targets.Add(rec);
                }
            }
            if (targets.Count == 0 && _decisionsGrid != null)
            {
                LlmDecisionRecord sel = _decisionsGrid.SelectedItem as LlmDecisionRecord;
                if (sel != null) targets.Add(sel);
            }
            return targets;
        }

        private void ExecuteCentralizedDecisionAction(string actionCode)
        {
            List<LlmDecisionRecord> targets = CollectTargetDecisionRows();
            if (targets.Count == 0)
            {
                if (_setFooterNotice != null) _setFooterNotice("Check one or more decision rows (or select a row) first.");
                return;
            }

            if (actionCode == "ALLOW" || actionCode == "BLOCK")
            {
                List<LlmDecisionRecord> netTargets = new List<LlmDecisionRecord>();
                for (int i = 0; i < targets.Count; i++)
                {
                    if (targets[i].HasNetworkTarget) netTargets.Add(targets[i]);
                }
                if (netTargets.Count == 0)
                {
                    if (_setFooterNotice != null) _setFooterNotice("Checked row(s) do not contain an external IP or domain target for firewall override.");
                    return;
                }
                targets = netTargets;
            }

            if (_requestBatchDecisionOverride != null)
            {
                _requestBatchDecisionOverride(targets, actionCode);
                ClearAllDecisionRows();
                return;
            }

            if (_requestDecisionOverride != null)
            {
                for (int i = 0; i < targets.Count; i++)
                {
                    string eff = actionCode == "TOGGLE_IGNORE"
                        ? (targets[i].IsIgnored ? "UNIGNORE" : "IGNORE")
                        : actionCode;
                    _requestDecisionOverride(targets[i], eff);
                }
                ClearAllDecisionRows();
            }
        }

        private void ExecuteCentralizedDecisionOpenMap()
        {
            List<LlmDecisionRecord> targets = CollectTargetDecisionRows();
            if (targets.Count == 0)
            {
                if (_setFooterNotice != null) _setFooterNotice("Check or select a decision row first to open its Forensic Discovery Map.");
                return;
            }
            for (int i = 0; i < targets.Count; i++)
            {
                if (!string.IsNullOrEmpty(targets[i].MapId))
                {
                    OpenDiscoveryMapById(targets[i].MapId);
                    return;
                }
            }
            if (_setFooterNotice != null) _setFooterNotice("Selected decision does not have a linked Discovery Map ID.");
        }

        // =====================================================================
        // SUB-PAGE 2: FORENSIC DISCOVERY MAP & REPORT (Forensics Mapping Style)
        // =====================================================================
        private Grid BuildDiscoveryMapSubPage()
        {
            Grid page = new Grid();
            page.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            page.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Border topCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 6, 12, 6),
                Margin = new Thickness(0, 0, 0, 7)
            };

            Grid tg = new Grid();
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(360) });
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock lbl = WidgetTheme.MakeSingleLineText("Discovery Report Map:", 11.0, FontWeights.SemiBold, WidgetTheme.BrushEmerald, WidgetTheme.FontUi);
            lbl.Margin = new Thickness(0, 0, 8, 0);
            SetColumn(lbl, 0);
            tg.Children.Add(lbl);

            _mapSelectorCombo = WidgetTheme.MakeDarkComboBox(false, "Select any generated Multi-Agent Sweep or Targeted Forensic Discovery Map");
            _mapSelectorCombo.MinHeight = 27;
            _mapSelectorCombo.SelectionChanged += delegate
            {
                if (_suppressMapComboEvent) return;
                LlmDiscoveryMapEntry sel = _mapSelectorCombo.SelectedItem as LlmDiscoveryMapEntry;
                if (sel != null)
                {
                    RenderSelectedDiscoveryMap(sel);
                }
            };
            SetColumn(_mapSelectorCombo, 1);
            tg.Children.Add(_mapSelectorCombo);

            _mapSummaryText = WidgetTheme.MakeSingleLineText(
                "Run an LLM sweep or targeted investigation to populate the Forensic Discovery Map.",
                10.8,
                FontWeights.Normal,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontUi);
            _mapSummaryText.Margin = new Thickness(12, 0, 12, 0);
            _mapSummaryText.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(_mapSummaryText, 2);
            tg.Children.Add(_mapSummaryText);

            StackPanel mapBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Button copyRepBtn = WidgetTheme.MakeTacticalButton("Copy Discovery Report", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(10, 3, 10, 3));
            copyRepBtn.MinHeight = 26;
            copyRepBtn.Margin = new Thickness(0, 0, 6, 0);
            copyRepBtn.Click += delegate { CopySelectedDiscoveryReport(); };
            mapBtns.Children.Add(copyRepBtn);

            Button exportRepBtn = WidgetTheme.MakeTacticalButton("Save Report (.md)", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 3, 10, 3));
            exportRepBtn.MinHeight = 26;
            exportRepBtn.Click += delegate { ExportSelectedDiscoveryReportMarkdown(); };
            mapBtns.Children.Add(exportRepBtn);

            SetColumn(mapBtns, 3);
            tg.Children.Add(mapBtns);
            topCard.Child = tg;
            SetRow(topCard, 0);
            page.Children.Add(topCard);

            string llmMapLayoutPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) ?? Path.GetTempPath(),
                "WinSecurePC",
                "llm-discovery-map-layout.json");
            _discoveryMapCanvas = new ForensicsWorkspaceControl(
                _ownerWindow,
                delegate(int pid, string procName, string procPath)
                {
                    if (pid > 0 && _pivotToProcessForensics != null)
                    {
                        _pivotToProcessForensics(pid, procName, procPath);
                    }
                },
                _setFooterNotice,
                llmMapLayoutPath);
            _discoveryMapCanvas.SetDiscoveryMapEmbedMode(true);

            SetRow(_discoveryMapCanvas, 1);
            page.Children.Add(_discoveryMapCanvas);
            return page;
        }

        // =====================================================================
        // DATA BINDING & ACTIONS
        // =====================================================================
        public void ApplyStatusSummaryFast(LlmStatusSummaryInfo status)
        {
            if (status == null) return;

            if (status.SweepInProgress)
            {
                _modePillText.Text = "● ANALYZING · " + (status.ActiveAgentName ?? "SWEEP");
                _modePillText.Foreground = WidgetTheme.BrushEmerald;
                _modePillBorder.Background = WidgetTheme.BrushCardBg;
                _modePillBorder.BorderBrush = WidgetTheme.BrushEmerald;
            }
            else if (status.ActivateLlm || string.Equals(status.OperatingMode, "Auto", StringComparison.OrdinalIgnoreCase))
            {
                string nextPart = status.NextAutoSweepSeconds > 0
                    ? string.Format(" (Next in {0}s)", status.NextAutoSweepSeconds)
                    : "";
                int mins = status.AutoIntervalMinutes > 0 ? status.AutoIntervalMinutes : 5;
                _modePillText.Text = string.Format("● READY · AUTO ({0}m){1}", mins, nextPart);
                _modePillText.Foreground = WidgetTheme.BrushEmerald;
                _modePillBorder.Background = WidgetTheme.BrushCardBg;
                _modePillBorder.BorderBrush = WidgetTheme.BrushEmerald;
            }
            else
            {
                _modePillText.Text = "■ DISABLED";
                _modePillText.Foreground = WidgetTheme.BrushTextSecondary;
                _modePillBorder.Background = WidgetTheme.BrushCardBg;
                _modePillBorder.BorderBrush = WidgetTheme.BrushBorderBright;
            }

            if (_providerModelBadge != null)
            {
                _providerModelBadge.Text = string.Format("{0}  ·  {1}",
                    !string.IsNullOrEmpty(status.ProviderDisplay) ? status.ProviderDisplay : "Not Configured",
                    !string.IsNullOrEmpty(status.ModelDisplay) ? status.ModelDisplay : "—");
            }
        }

        public void ApplyOverviewReport(LlmOverviewReport rep)
        {
            if (rep == null) return;
            _currentOverview = rep;

            if (rep.Status != null)
            {
                ApplyStatusSummaryFast(rep.Status);
            }

            // 1. Update 5 Agent Cards
            if (rep.Agents != null)
            {
                for (int i = 0; i < rep.Agents.Count; i++)
                {
                    LlmAgentStatusCard a = rep.Agents[i];
                    AgentCardUiRefs ui;
                    if (a != null && _agentCards.TryGetValue(a.AgentId, out ui))
                    {
                        string st = (a.State ?? "Idle").ToUpperInvariant();
                        ui.StateText.Text = st;
                        Brush stFg = WidgetTheme.BrushTextSecondary;
                        Brush stBg = WidgetTheme.BrushCardAltBg;
                        if (st == "ANALYZING") { stFg = WidgetTheme.BrushCyan; stBg = WidgetTheme.BrushCyanDim; }
                        else if (st == "ALERT") { stFg = WidgetTheme.BrushCrimsonBright; stBg = WidgetTheme.BrushCrimsonDim; }
                        else if (st == "ERROR") { stFg = WidgetTheme.BrushAmberBright; stBg = WidgetTheme.BrushAmberDim; }
                        else if (st == "COMPLETED") { stFg = WidgetTheme.BrushEmerald; stBg = WidgetTheme.BrushEmeraldDim; }

                        ui.StateText.Foreground = stFg;
                        ui.StatePill.Background = stBg;
                        ui.StatePill.BorderBrush = stFg;
                        ui.CardBorder.BorderBrush = (st == "ALERT" || st == "ANALYZING") ? stFg : WidgetTheme.BrushBorder;

                        ui.ThreatText.Text = "Threat: " + (a.ThreatLevel ?? "UNRATED");
                        ui.ThreatText.Foreground = (Brush)LlmDecisionBadgeForegroundConverter.Instance.Convert(a.ThreatLevel, typeof(Brush), null, CultureInfo.InvariantCulture);
                        ui.MetricsText.Text = string.Format("{0} finding{1}{2}",
                            a.FindingsCount,
                            a.FindingsCount == 1 ? "" : "s",
                            a.DurationMs > 0 ? (" · " + a.DurationMs + "ms") : "");
                        ui.SummaryText.Text = !string.IsNullOrEmpty(a.SummaryText) ? a.SummaryText : "Ready.";
                        ui.SummaryText.ToolTip = ui.SummaryText.Text;
                    }
                }
            }

            // 2. Executive Briefing
            string sweepTime = (rep.Status != null && !string.IsNullOrEmpty(rep.Status.LastSweepUtcIso))
                ? ("  ·  Last Sweep: " + UserDisplaySettings.Current.FormatRecordDateTime(rep.Status.LastSweepUtcIso, null, null))
                : "";
            _execHeadlineText.Text = "DEFENSIVE FORENSICS DIRECTOR BRIEFING" + sweepTime;
            _execNarrativeBox.Text = !string.IsNullOrEmpty(rep.ExecutiveSummary)
                ? rep.ExecutiveSummary
                : "No LLM sweep executed yet.";

            // 3. Binary Verification Table
            List<LlmBinaryVerificationRow> bins = rep.BinaryAudits ?? new List<LlmBinaryVerificationRow>();
            _binaryAuditCountBadge.Text = string.Format("{0} Binar{1} Verified", bins.Count, bins.Count == 1 ? "y" : "ies");
            _binaryAuditGrid.ItemsSource = bins;

            // 4. Decisions Table
            RebindDecisionsGrid();

            // 5. Discovery Maps Dropdown
            List<LlmDiscoveryMapEntry> maps = rep.DiscoveryMaps ?? new List<LlmDiscoveryMapEntry>();
            string prevMapId = null;
            LlmDiscoveryMapEntry prevSel = _mapSelectorCombo.SelectedItem as LlmDiscoveryMapEntry;
            if (prevSel != null) prevMapId = prevSel.MapId;

            _suppressMapComboEvent = true;
            _mapSelectorCombo.Items.Clear();
            int selectIdx = 0;
            for (int i = 0; i < maps.Count; i++)
            {
                _mapSelectorCombo.Items.Add(maps[i]);
                if (!string.IsNullOrEmpty(prevMapId) && string.Equals(maps[i].MapId, prevMapId, StringComparison.OrdinalIgnoreCase))
                {
                    selectIdx = i;
                }
            }
            if (_mapSelectorCombo.Items.Count > 0)
            {
                _mapSelectorCombo.SelectedIndex = selectIdx;
                RenderSelectedDiscoveryMap(_mapSelectorCombo.Items[selectIdx] as LlmDiscoveryMapEntry);
            }
            _suppressMapComboEvent = false;
        }

        public void OpenDiscoveryMapById(string mapId)
        {
            SwitchSubPage(2);
            if (_mapSelectorCombo == null || _mapSelectorCombo.Items.Count == 0) return;

            for (int i = 0; i < _mapSelectorCombo.Items.Count; i++)
            {
                LlmDiscoveryMapEntry m = _mapSelectorCombo.Items[i] as LlmDiscoveryMapEntry;
                if (m != null && (string.IsNullOrEmpty(mapId) || string.Equals(m.MapId, mapId, StringComparison.OrdinalIgnoreCase)))
                {
                    _mapSelectorCombo.SelectedIndex = i;
                    RenderSelectedDiscoveryMap(m);
                    return;
                }
            }
            _mapSelectorCombo.SelectedIndex = 0;
            RenderSelectedDiscoveryMap(_mapSelectorCombo.Items[0] as LlmDiscoveryMapEntry);
        }

        public void SelectLatestDiscoveryMapAndShow()
        {
            SwitchSubPage(2);
            if (_mapSelectorCombo != null && _mapSelectorCombo.Items.Count > 0)
            {
                _mapSelectorCombo.SelectedIndex = 0;
                RenderSelectedDiscoveryMap(_mapSelectorCombo.Items[0] as LlmDiscoveryMapEntry);
            }
        }

        private void RenderSelectedDiscoveryMap(LlmDiscoveryMapEntry entry)
        {
            if (entry == null || _discoveryMapCanvas == null) return;
            _mapSummaryText.Text = string.Format("[{0}] {1}  —  {2}",
                entry.ThreatLevel ?? "REPORT",
                entry.Title ?? "Forensic Discovery Map",
                entry.ExecutiveNarrative ?? "");
            _mapSummaryText.ToolTip = entry.ExecutiveNarrative;
            if (entry.MapReport != null)
            {
                _discoveryMapCanvas.ApplyReport(entry.MapReport);
            }
        }

        private void TriggerManualFocusAnalysis()
        {
            if (_requestTargetedAnalysis == null) return;
            string rawTarget = (_focusTargetBox.Text ?? "").Trim();
            string rawQuestion = (_focusQuestionBox.Text ?? "").Trim();

            int pid = 0;
            string procOrSvc = "";
            string ip = "";
            string dom = "";

            if (!string.IsNullOrEmpty(rawTarget))
            {
                int parsedPid;
                System.Net.IPAddress parsedIp;
                if (int.TryParse(rawTarget, out parsedPid) && parsedPid > 0)
                {
                    pid = parsedPid;
                }
                else if (System.Net.IPAddress.TryParse(rawTarget.Split(':')[0], out parsedIp))
                {
                    ip = rawTarget;
                }
                else if (rawTarget.Contains(".") && !rawTarget.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !rawTarget.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                {
                    dom = rawTarget;
                }
                else
                {
                    procOrSvc = rawTarget;
                }
            }

            _requestTargetedAnalysis(pid, procOrSvc, ip, dom, rawQuestion);
        }

        public void PrefillAndTriggerTarget(int pid, string procOrSvc, string ip, string domain)
        {
            string label = !string.IsNullOrEmpty(procOrSvc) ? procOrSvc : (!string.IsNullOrEmpty(domain) ? domain : (!string.IsNullOrEmpty(ip) ? ip : (pid > 0 ? pid.ToString() : "")));
            if (_focusTargetBox != null) _focusTargetBox.Text = label;
            if (_requestTargetedAnalysis != null)
            {
                _requestTargetedAnalysis(pid, procOrSvc, ip, domain, "Analyze this target's binary catalog signature, triggers, and network connections and generate a Forensic Discovery Map.");
            }
        }

        private void RebindDecisionsGrid()
        {
            if (_decisionsGrid == null) return;
            List<LlmDecisionRecord> src = (_currentOverview != null && _currentOverview.Decisions != null)
                ? _currentOverview.Decisions
                : new List<LlmDecisionRecord>();

            int ignoredTotal = 0;
            for (int i = 0; i < src.Count; i++)
            {
                if (src[i] != null && src[i].IsIgnored) ignoredTotal++;
            }
            if (_chkShowIgnored != null)
            {
                _chkShowIgnored.Content = string.Format("Show Ignored ({0})", ignoredTotal);
            }

            bool includeIgnored = _chkShowIgnored != null && _chkShowIgnored.IsChecked == true;
            string q = (_decisionSearchBox != null ? _decisionSearchBox.Text : "") ?? "";
            q = q.Trim();

            List<LlmDecisionRecord> filtered = new List<LlmDecisionRecord>();
            for (int i = 0; i < src.Count; i++)
            {
                LlmDecisionRecord d = src[i];
                if (d == null) continue;
                if (d.IsIgnored && !includeIgnored) continue;

                if (_activeDecisionFilter == "BLOCKED")
                {
                    if (d.Decision != "BLOCKED" && d.Decision != "USER_BLOCKED" && d.Decision != "PROCESS_KILLED" && d.Decision != "SERVICE_STOPPED")
                        continue;
                }
                else if (_activeDecisionFilter == "SUSPICIOUS")
                {
                    if (d.Decision != "SUSPICIOUS") continue;
                }
                else if (_activeDecisionFilter == "ALLOWED")
                {
                    if (d.Decision != "ALLOWED" && d.Decision != "USER_ALLOWED") continue;
                }
                else if (_activeDecisionFilter == "PROCESS_BINARY")
                {
                    bool isProcBin = (d.Category != null && (d.Category.IndexOf("Process", StringComparison.OrdinalIgnoreCase) >= 0 || d.Category.IndexOf("Binary", StringComparison.OrdinalIgnoreCase) >= 0));
                    if (!isProcBin) continue;
                }

                if (!string.IsNullOrEmpty(q))
                {
                    bool hit = ContainsText(d.ProcessServiceDisplay, q) ||
                               ContainsText(d.TargetDisplay, q) ||
                               ContainsText(d.Decision, q) ||
                               ContainsText(d.Category, q) ||
                               ContainsText(d.ActionTaken, q) ||
                               ContainsText(d.EvidenceSummary, q);
                    if (!hit) continue;
                }

                d.IsRowChecked = _checkedDecisionIds.Contains(GetDecisionStableKey(d));
                filtered.Add(d);
            }

            _decisionsCountBadge.Text = string.Format("{0} Decision{1}", filtered.Count, filtered.Count == 1 ? "" : "s");
            _decisionsGrid.ItemsSource = filtered;
            UpdateDecisionsCheckedCountBadge();
        }

        private void SyncDecisionCategoryButtons()
        {
            if (_decisionSubSubBannerBorder != null)
            {
                SurfaceThemePalette.ApplyTabBannerStrip(_decisionSubSubBannerBorder, "banner.subsub_tabs");
            }
            if (_decisionFilterBtns == null) return;
            string activeSubSubKey = SurfaceColorCatalog.GetLlmDecisionSubSubSurfaceKey(0);
            for (int i = 0; i < _decisionFilterBtns.Length; i++)
            {
                bool active = string.Equals(DecisionFilterCodes[i], _activeDecisionFilter, StringComparison.OrdinalIgnoreCase);
                string subSubKey = SurfaceColorCatalog.GetLlmDecisionSubSubSurfaceKey(i);
                if (active) activeSubSubKey = subSubKey;
                SurfaceThemePalette.StyleDropdownSubSubButton(_decisionFilterBtns[i], subSubKey, active);
            }
            if (_decisionSubSubStageBorder != null)
            {
                SurfaceThemePalette.ApplyShadedSurfaceToContainer(_decisionSubSubStageBorder, _decisionSubSubStageBorder, activeSubSubKey);
            }
        }

        private void AttachBinaryGridContextMenu()
        {
            _binaryAuditGrid.MouseRightButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                DependencyObject dep = e.OriginalSource as DependencyObject;
                while (dep != null && !(dep is DataGridRow)) dep = VisualTreeHelper.GetParent(dep);
                DataGridRow dgr = dep as DataGridRow;
                if (dgr != null && dgr.Item != null) _binaryAuditGrid.SelectedItem = dgr.Item;

                LlmBinaryVerificationRow row = _binaryAuditGrid.SelectedItem as LlmBinaryVerificationRow;
                if (row == null) return;

                ForensicContextTarget target = new ForensicContextTarget
                {
                    HeaderTitle = row.ProcessAndPidDisplay,
                    HeaderSubtitle = "BINARY CATALOG & AUTHENTICODE AUDIT · " + (row.OverallVerdict ?? "VERIFIED"),
                    Pid = row.Pid,
                    ProcessOrServiceName = !string.IsNullOrEmpty(row.ServiceName) ? (row.ProcessName + " [" + row.ServiceName + "]") : row.ProcessName,
                    ExecutablePath = row.FilePath,
                    ModalOwnerWindow = _ownerWindow
                };

                ContextMenu cm = ForensicContextMenuBuilder.CreateUniversalMenu(_binaryAuditGrid, target, delegate(ContextMenu m)
                {
                    m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("CRYPTOGRAPHIC HASHES & PROOF"));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy SHA-256 Digest", WidgetTheme.BrushCyan, !string.IsNullOrEmpty(row.Sha256Hex), delegate
                    {
                        Clipboard.SetText(row.Sha256Hex ?? "");
                        if (_setFooterNotice != null) _setFooterNotice("Copied SHA-256 -> " + row.Sha256Hex);
                    }));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Full Binary Verification Proof", WidgetTheme.BrushTextPrimary, true, delegate
                    {
                        string line = string.Format("{0} | {1} | SHA256={2} | {3} | {4} | VT={5} | Modules={6}",
                            row.ProcessAndPidDisplay, row.FilePath, row.Sha256Hex, row.CatalogStatus, row.SignatureAndRootStatus, row.VirusTotalStatus, row.LoadedModulesStatus);
                        Clipboard.SetText(line);
                        if (_setFooterNotice != null) _setFooterNotice("Copied full binary verification proof to clipboard.");
                    }));
                });

                cm.PlacementTarget = _binaryAuditGrid;
                cm.Placement = PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
        }

        private void AttachDecisionsGridContextMenu()
        {
            if (_decisionsGrid == null) return;
            _decisionsGrid.MouseDoubleClick += delegate(object s, MouseButtonEventArgs e)
            {
                if (ForensicContextMenuBuilder.IsInteractiveButtonOrColumnHeader(e.OriginalSource as DependencyObject)) return;
                LlmDecisionRecord rec = _decisionsGrid.SelectedItem as LlmDecisionRecord;
                if (rec != null && _pivotToProcessForensics != null)
                {
                    _pivotToProcessForensics(rec.Pid, rec.ProcessName ?? rec.ServiceName ?? "", rec.BinaryPath ?? "");
                }
            };
            _decisionsGrid.MouseRightButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                DependencyObject dep = e.OriginalSource as DependencyObject;
                while (dep != null && !(dep is DataGridRow)) dep = VisualTreeHelper.GetParent(dep);
                DataGridRow dgr = dep as DataGridRow;
                if (dgr != null && dgr.Item != null) _decisionsGrid.SelectedItem = dgr.Item;

                LlmDecisionRecord rec = _decisionsGrid.SelectedItem as LlmDecisionRecord;
                if (rec == null) return;

                ForensicContextTarget target = new ForensicContextTarget
                {
                    HeaderTitle = rec.ProcessServiceDisplay + (!string.IsNullOrEmpty(rec.TargetDisplay) ? (" · " + rec.TargetDisplay) : ""),
                    HeaderSubtitle = string.Format("LLM DECISION LEDGER · {0} · {1}", rec.Severity ?? "INFO", rec.Decision ?? "FLAGGED"),
                    Pid = rec.Pid,
                    ProcessOrServiceName = !string.IsNullOrEmpty(rec.ServiceName) && !string.IsNullOrEmpty(rec.ProcessName)
                        ? (rec.ProcessName + " [" + rec.ServiceName + "]")
                        : (rec.ProcessName ?? rec.ServiceName ?? ""),
                    ExecutablePath = rec.BinaryPath,
                    Domain = rec.TargetDomain,
                    RemoteIp = rec.TargetIp,
                    RemotePort = rec.TargetPort,
                    ModalOwnerWindow = _ownerWindow
                };

                ContextMenu cm = ForensicContextMenuBuilder.CreateUniversalMenu(_decisionsGrid, target, delegate(ContextMenu m)
                {
                    m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("LLM OPERATOR OVERRIDES"));
                    if (rec.HasNetworkTarget && _requestDecisionOverride != null)
                    {
                        m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("✓ Allow Target & Override LLM Block", WidgetTheme.BrushEmerald, true, delegate
                        {
                            _requestDecisionOverride(rec, "ALLOW");
                        }));
                        m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("⛔ Block Target in Kernel WFP & Firewall", WidgetTheme.BrushCrimsonBright, true, delegate
                        {
                            _requestDecisionOverride(rec, "BLOCK");
                        }));
                    }
                    if (_requestDecisionOverride != null)
                    {
                        m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                            rec.IsIgnored ? "Unignore LLM Notification" : "Ignore Repeating LLM Notification",
                            WidgetTheme.BrushAmberBright,
                            true,
                            delegate { _requestDecisionOverride(rec, rec.IsIgnored ? "UNIGNORE" : "IGNORE"); }));
                    }
                    if (!string.IsNullOrEmpty(rec.MapId))
                    {
                        m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("🗺 Open Linked Forensic Discovery Map", WidgetTheme.BrushCyan, true, delegate
                        {
                            OpenDiscoveryMapById(rec.MapId);
                        }));
                    }
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Decision Forensic Summary", WidgetTheme.BrushTextPrimary, true, delegate
                    {
                        Clipboard.SetText(string.Format("{0} | {1} [{2}] | {3} | Target={4} | Action={5} | {6}",
                            rec.DisplayDateTime, rec.Decision, rec.Severity, rec.ProcessServiceDisplay, rec.TargetDisplay, rec.ActionTaken, rec.EvidenceSummary));
                        if (_setFooterNotice != null) _setFooterNotice("Copied LLM decision forensic record to clipboard.");
                    }));
                });

                cm.PlacementTarget = _decisionsGrid;
                cm.Placement = PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
        }

        private string BuildFormattedDiscoveryMarkdown(LlmDiscoveryMapEntry m)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("# WinSecurePC — LLM Multi-Agent Forensic Discovery Report");
            sb.AppendLine();
            sb.AppendLine("- **Title:** " + (m.Title ?? "Forensic Discovery Report"));
            sb.AppendLine("- **Threat Rating:** `" + (m.ThreatLevel ?? "REPORT") + "`");
            sb.AppendLine("- **Generated:** " + UserDisplaySettings.Current.FormatRecordDateTime(m.CreatedUtcIso, null, null));
            sb.AppendLine("- **Target Scope:** " + (m.TargetSummary ?? "Host Sweep"));
            sb.AppendLine();
            sb.AppendLine("## Director Executive Summary");
            sb.AppendLine(m.ExecutiveNarrative ?? "—");
            sb.AppendLine();

            if (m.MapReport != null && m.MapReport.GraphNodes != null)
            {
                sb.AppendLine("## Discovered Forensic Map Nodes (" + m.MapReport.GraphNodes.Count + ")");
                for (int i = 0; i < m.MapReport.GraphNodes.Count; i++)
                {
                    ForensicGraphNode n = m.MapReport.GraphNodes[i];
                    if (n == null) continue;
                    sb.AppendLine("### " + (i + 1) + ". [" + (n.Callout ?? n.Kind) + "] " + (n.Title ?? "Node"));
                    if (!string.IsNullOrEmpty(n.Subtitle)) sb.AppendLine("- **Summary:** " + n.Subtitle);
                    if (!string.IsNullOrEmpty(n.DetailLine1)) sb.AppendLine("- " + n.DetailLine1);
                    if (!string.IsNullOrEmpty(n.DetailLine2)) sb.AppendLine("- " + n.DetailLine2);
                    if (!string.IsNullOrEmpty(n.DetailLine3)) sb.AppendLine("- " + n.DetailLine3);
                    sb.AppendLine();
                }
            }
            return sb.ToString();
        }

        private void CopySelectedDiscoveryReport()
        {
            LlmDiscoveryMapEntry sel = _mapSelectorCombo != null ? _mapSelectorCombo.SelectedItem as LlmDiscoveryMapEntry : null;
            if (sel == null)
            {
                if (_setFooterNotice != null) _setFooterNotice("Run an LLM analysis first to generate a Discovery Report.");
                return;
            }
            Clipboard.SetText(BuildFormattedDiscoveryMarkdown(sel));
            if (_setFooterNotice != null) _setFooterNotice("Copied Forensic Discovery Report to clipboard.");
        }

        private void ExportSelectedDiscoveryReportMarkdown()
        {
            LlmDiscoveryMapEntry sel = _mapSelectorCombo != null ? _mapSelectorCombo.SelectedItem as LlmDiscoveryMapEntry : null;
            if (sel == null)
            {
                if (_setFooterNotice != null) _setFooterNotice("Run an LLM analysis first to save a Discovery Report.");
                return;
            }

            SaveFileDialog dlg = new SaveFileDialog
            {
                Title = "Save Forensic Discovery Report (.md)",
                Filter = "Markdown Report (*.md)|*.md|Text File (*.txt)|*.txt",
                DefaultExt = ".md",
                AddExtension = true,
                OverwritePrompt = true,
                FileName = "WinSecurePC-Forensic-Discovery-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".md"
            };
            bool? ok = _ownerWindow != null ? dlg.ShowDialog(_ownerWindow) : dlg.ShowDialog();
            if (ok == true && !string.IsNullOrEmpty(dlg.FileName))
            {
                string safePath;
                string err;
                if (!InputSecurityGuard.TryValidateSafeLocalOutputFile(dlg.FileName, null, new string[] { ".md", ".txt" }, out safePath, out err))
                {
                    if (_setFooterNotice != null) _setFooterNotice("Report save rejected: " + err);
                    return;
                }
                File.WriteAllText(safePath, BuildFormattedDiscoveryMarkdown(sel), new UTF8Encoding(false));
                if (_setFooterNotice != null) _setFooterNotice("Saved Forensic Discovery Report -> " + safePath);
            }
        }

        private static TextBox MakeInputBox(string tooltip)
        {
            TextBox tb = new TextBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(7, 4, 7, 4),
                MinHeight = 27,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.4,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = tooltip
            };
            WidgetTheme.HardenTextInput(tb, InputSecurityGuard.MaxPathInputLength);
            return tb;
        }

        private static DataGridTemplateColumn MakeColoredVerdictColumn(string header, string bindingPath, double minW, double maxW)
        {
            FrameworkElementFactory tb = new FrameworkElementFactory(typeof(TextBlock));
            tb.SetBinding(TextBlock.TextProperty, new Binding(bindingPath));
            Binding fg = new Binding(bindingPath);
            fg.Converter = LlmDecisionBadgeForegroundConverter.Instance;
            tb.SetBinding(TextBlock.ForegroundProperty, fg);
            tb.SetValue(TextBlock.FontFamilyProperty, WidgetTheme.FontMono);
            tb.SetValue(TextBlock.FontSizeProperty, 10.8);
            tb.SetValue(TextBlock.FontWeightProperty, FontWeights.Bold);
            tb.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            tb.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            tb.SetValue(FrameworkElement.MarginProperty, new Thickness(6, 0, 6, 0));

            return new DataGridTemplateColumn
            {
                Header = header,
                CellTemplate = new DataTemplate { VisualTree = tb },
                ClipboardContentBinding = new Binding(bindingPath),
                SortMemberPath = bindingPath,
                CanUserSort = true,
                CanUserResize = true,
                Width = DataGridLength.Auto,
                MinWidth = minW,
                MaxWidth = double.PositiveInfinity
            };
        }

        private static ControlTemplate BuildCompactActionButtonTemplate(string text, Brush fg, Brush bg)
        {
            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "ActBd";
            bd.SetValue(Border.BackgroundProperty, bg);
            bd.SetValue(Border.BorderBrushProperty, fg);
            bd.SetValue(Border.BorderThicknessProperty, new Thickness(1));
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(4));
            bd.SetValue(Border.PaddingProperty, new Thickness(7, 1.5, 7, 1.5));

            FrameworkElementFactory tb = new FrameworkElementFactory(typeof(TextBlock));
            tb.SetValue(TextBlock.TextProperty, text);
            tb.SetValue(TextBlock.FontFamilyProperty, WidgetTheme.FontUi);
            tb.SetValue(TextBlock.FontSizeProperty, 10.4);
            tb.SetValue(TextBlock.FontWeightProperty, FontWeights.Bold);
            tb.SetValue(TextBlock.ForegroundProperty, fg);
            bd.AppendChild(tb);

            ControlTemplate ct = new ControlTemplate(typeof(Button));
            ct.VisualTree = bd;
            Trigger hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hover.Setters.Add(new Setter(Border.BackgroundProperty, WidgetTheme.BrushCardAltBg, "ActBd"));
            hover.Setters.Add(new Setter(Border.BorderBrushProperty, WidgetTheme.BrushSoftWhite, "ActBd"));
            ct.Triggers.Add(hover);
            ct.Seal();
            return ct;
        }

        private static ControlTemplate BuildDynamicContentButtonTemplate(Brush fg, Brush bg)
        {
            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "DynBd";
            bd.SetValue(Border.BackgroundProperty, bg);
            bd.SetValue(Border.BorderBrushProperty, WidgetTheme.BrushBorderBright);
            bd.SetValue(Border.BorderThicknessProperty, new Thickness(1));
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(4));
            bd.SetValue(Border.PaddingProperty, new Thickness(7, 1.5, 7, 1.5));

            FrameworkElementFactory cp = new FrameworkElementFactory(typeof(ContentPresenter));
            cp.SetValue(TextElement.FontFamilyProperty, WidgetTheme.FontUi);
            cp.SetValue(TextElement.FontSizeProperty, 10.4);
            cp.SetValue(TextElement.FontWeightProperty, FontWeights.SemiBold);
            cp.SetValue(TextElement.ForegroundProperty, fg);
            cp.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            bd.AppendChild(cp);

            ControlTemplate ct = new ControlTemplate(typeof(Button));
            ct.VisualTree = bd;
            Trigger hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hover.Setters.Add(new Setter(Border.BackgroundProperty, WidgetTheme.BrushCardAltBg, "DynBd"));
            hover.Setters.Add(new Setter(Border.BorderBrushProperty, fg, "DynBd"));
            ct.Triggers.Add(hover);
            ct.Seal();
            return ct;
        }

        private static bool ContainsText(string hay, string needle)
        {
            return !string.IsNullOrEmpty(hay) && hay.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0;
        }
    }
}
