using System;
using System.Collections.Generic;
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
using System.Windows.Shell;
using System.Windows.Threading;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    /// <summary>
    /// v6.2.0 Live Simulated Virtual Honeypot Environment &amp; Decoy Sandbox Monitor (ENTERPRISE Tier 3+ Only).
    /// Displays:
    /// - The isolated zero-host-access virtual environment topology (Virtual Personas, Emulated Linux/Vault/SMB Nodes,
    ///   Virtual Decoy Filesystem &amp; Canary Bait Mounts, and Inbound Decoy Port Listeners),
    /// - Live &amp; Contained Attacker Sandbox Traffic &amp; Actions Ledger (with 3-Layer WHOIS/DNS/Hosting attribution),
    /// - Live Interactive Virtual Terminal &amp; Protocol Replay Console watching every probe, login attempt, canary replay,
    ///   virtual filesystem read, and dropper command inside the isolated honeypot in real time.
    /// </summary>
    public sealed class HoneypotSandboxMonitorControl : Grid
    {
        private readonly Window _ownerWindow;
        private readonly string _baseDir;
        private readonly bool _isPopoutInstance;
        private readonly Action _requestRefresh;
        private readonly Action _jumpToWhitePapers;
        private readonly Action<string> _setFooterNotice;

        private TextBlock _kpiIsolationVal;
        private TextBlock _kpiListeningVal;
        private TextBlock _kpiLiveSessionsVal;
        private TextBlock _kpiTotalTrappedVal;
        private TextBlock _kpiCanaryReplayVal;

        private Canvas _virtualEnvDiagramCanvas;
        private UniformGrid _virtualPortsListHost;
        private DataGrid _sessionsGrid;
        private TextBlock _consoleHeaderTitle;
        private TextBlock _consoleInfraBadge;
        private TextBox _virtualTerminalBox;

        private ThreatVaultOverviewReport _latestReport;
        private HoneypotSandboxWindow _activePopout;

        public DataGrid SessionsGrid
        {
            get { return _sessionsGrid; }
        }

        public HoneypotSandboxMonitorControl(
            Window ownerWindow,
            string baseDir,
            bool isPopoutInstance,
            Action requestRefresh,
            Action jumpToWhitePapers,
            Action<string> setFooterNotice)
        {
            _ownerWindow = ownerWindow;
            _baseDir = string.IsNullOrEmpty(baseDir) ? AppDomain.CurrentDomain.BaseDirectory : baseDir;
            _isPopoutInstance = isPopoutInstance;
            _requestRefresh = requestRefresh;
            _jumpToWhitePapers = jumpToWhitePapers;
            _setFooterNotice = setFooterNotice;

            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            RowDefinitions.Add(new RowDefinition { Height = new GridLength(1.05, GridUnitType.Star), MinHeight = 205 });
            RowDefinitions.Add(new RowDefinition { Height = new GridLength(1.15, GridUnitType.Star), MinHeight = 195 });

            BuildTopKpiAndActionStrip();
            BuildMiddleVirtualEnvironmentAndConsoleRow();
            BuildBottomSessionsTrafficLedger();

            SizeChanged += delegate
            {
                RenderVirtualEnvironmentTopology();
            };
        }

        private void BuildTopKpiAndActionStrip()
        {
            Border topBar = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 0, 0, 7)
            };

            Grid g = new Grid();
            for (int c = 0; c < 5; c++)
            {
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            }
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            g.Children.Add(MakeKpiCell(0, "SANDBOX CONTAINMENT", "ZERO-HOST RAM", WidgetTheme.BrushEmerald, out _kpiIsolationVal));
            g.Children.Add(MakeKpiCell(1, "LISTENING DECOY PORTS", "0 ACTIVE", WidgetTheme.BrushCyan, out _kpiListeningVal));
            g.Children.Add(MakeKpiCell(2, "LIVE ATTACKER SESSIONS", "0 LIVE", WidgetTheme.BrushEmerald, out _kpiLiveSessionsVal));
            g.Children.Add(MakeKpiCell(3, "TRAPPED SESSIONS / HITS", "0 TOTAL", WidgetTheme.BrushAmberBright, out _kpiTotalTrappedVal));
            g.Children.Add(MakeKpiCell(4, "CANARY CRED REPLAYS", "0 MATCHED", WidgetTheme.BrushCrimsonBright, out _kpiCanaryReplayVal));

            StackPanel actions = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(10, 0, 0, 0)
            };

            Button btnWhois = WidgetTheme.MakeTacticalButton(
                "🌐 Attacker WHOIS/DNS",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(9, 4, 9, 4));
            btnWhois.MinHeight = 25;
            btnWhois.Margin = new Thickness(0, 0, 6, 0);
            btnWhois.ToolTip = "Inspect 3-Layer WHOIS Registration, Authoritative DNS & Web Hosting / Proxy for the selected attacker IP";
            btnWhois.Click += delegate { OpenSelectedAttackerThreeLayerInfra(); };
            actions.Children.Add(btnWhois);

            if (_jumpToWhitePapers != null)
            {
                Button btnWp = WidgetTheme.MakeTacticalButton(
                    "📄 5W1H WhitePapers",
                    WidgetTheme.BrushEmerald,
                    WidgetTheme.BrushEmeraldDim,
                    WidgetTheme.BrushEmerald,
                    new Thickness(9, 4, 9, 4));
                btnWp.MinHeight = 25;
                btnWp.Margin = new Thickness(0, 0, 6, 0);
                btnWp.Click += delegate { _jumpToWhitePapers(); };
                actions.Children.Add(btnWp);
            }

            Button shotBtn = WidgetTheme.MakeForensicScreenshotButton(
                delegate { return this; },
                delegate { return Window.GetWindow(this) ?? _ownerWindow; },
                delegate { return "HoneypotSandbox"; },
                _setFooterNotice,
                new Thickness(8, 4, 8, 4));
            shotBtn.MinHeight = 25;
            shotBtn.Margin = new Thickness(0, 0, 6, 0);
            actions.Children.Add(shotBtn);

            if (!_isPopoutInstance)
            {
                Button btnPopout = WidgetTheme.MakeTacticalButton(
                    "⤢ Pop-Out Sandbox Window",
                    WidgetTheme.BrushRoyalPurpleOutline,
                    WidgetTheme.BrushRoyalPurpleDim,
                    WidgetTheme.BrushRoyalPurpleOutline,
                    new Thickness(10, 4, 10, 4));
                btnPopout.MinHeight = 25;
                btnPopout.ToolTip = "Open a dedicated floating Honeypot Sandbox Display Window to watch live simulated virtual environment traffic & attacker actions";
                btnPopout.Click += delegate { OpenPopoutSandboxWindow(); };
                actions.Children.Add(btnPopout);
            }

            SetColumn(actions, 5);
            g.Children.Add(actions);

            topBar.Child = g;
            SetRow(topBar, 0);
            Children.Add(topBar);
        }

        private void BuildMiddleVirtualEnvironmentAndConsoleRow()
        {
            Grid mid = new Grid { Margin = new Thickness(0, 0, 0, 7) };
            mid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.08, GridUnitType.Star) });
            mid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            mid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.18, GridUnitType.Star) });

            // Left Card: Simulated Virtual Environment Architecture, Emulated Filesystem & Decoy Listeners
            Border envCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushRoyalPurpleOutline,
                BorderThickness = new Thickness(1.3),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 7, 10, 7),
                ClipToBounds = true
            };
            Grid eg = new Grid();
            eg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            eg.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            eg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            StackPanel envHdr = new StackPanel { Margin = new Thickness(0, 0, 0, 5) };
            envHdr.Children.Add(WidgetTheme.MakeSingleLineText(
                "🖥  SIMULATED VIRTUAL HONEYPOT ENVIRONMENT (ISOLATED IN-MEMORY PERSONAS)",
                11.3,
                FontWeights.Bold,
                WidgetTheme.BrushRoyalPurpleOutline,
                WidgetTheme.FontMono));
            envHdr.Children.Add(WidgetTheme.MakeSingleLineText(
                "Synthetic Linux Bastion, Tier-0 HTTP Escrow Vault & SMB Decoy Nodes — zero real host filesystem or OS command execution",
                10.1,
                FontWeights.Normal,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontUi));
            SetRow(envHdr, 0);
            eg.Children.Add(envHdr);

            _virtualEnvDiagramCanvas = new Canvas
            {
                Background = WidgetTheme.FreezeBrush(Color.FromRgb(8, 13, 23)),
                ClipToBounds = true,
                MinHeight = 115
            };
            Border canvasBd = new Border
            {
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Child = _virtualEnvDiagramCanvas,
                ClipToBounds = true
            };
            SetRow(canvasBd, 1);
            eg.Children.Add(canvasBd);

            _virtualPortsListHost = new UniformGrid { Columns = 2, Margin = new Thickness(0, 6, 0, 0) };
            SetRow(_virtualPortsListHost, 2);
            eg.Children.Add(_virtualPortsListHost);

            envCard.Child = eg;
            SetColumn(envCard, 0);
            mid.Children.Add(envCard);

            // Right Card: Live Virtual Terminal & Protocol Action Stream
            Border termCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(1.3),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 7, 10, 7)
            };
            Grid tg = new Grid();
            tg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            tg.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Grid termHdr = new Grid { Margin = new Thickness(0, 0, 0, 5) };
            termHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            termHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel thLeft = new StackPanel();
            _consoleHeaderTitle = WidgetTheme.MakeSingleLineText(
                "VIRTUAL SHELL & PROTOCOL INTERACTION WATCH",
                11.3,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            _consoleInfraBadge = WidgetTheme.MakeSingleLineText(
                "Select a trapped session below (or wait for live probe) to watch attacker commands & virtual responses",
                10.0,
                FontWeights.Normal,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            thLeft.Children.Add(_consoleHeaderTitle);
            thLeft.Children.Add(_consoleInfraBadge);
            SetColumn(thLeft, 0);
            termHdr.Children.Add(thLeft);

            Button btnCopyTerm = WidgetTheme.MakeTacticalButton(
                "📋 Copy Transcript",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(8, 3, 8, 3));
            btnCopyTerm.MinHeight = 23;
            btnCopyTerm.Click += delegate
            {
                if (!string.IsNullOrEmpty(_virtualTerminalBox.Text))
                {
                    WidgetTheme.TrySetClipboardTextSafe(_virtualTerminalBox.Text);
                    if (_setFooterNotice != null) _setFooterNotice("Copied Honeypot Sandbox session transcript to clipboard.");
                }
            };
            SetColumn(btnCopyTerm, 1);
            termHdr.Children.Add(btnCopyTerm);
            SetRow(termHdr, 0);
            tg.Children.Add(termHdr);

            _virtualTerminalBox = new TextBox
            {
                IsReadOnly = true,
                AcceptsReturn = true,
                TextWrapping = TextWrapping.Wrap,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Background = WidgetTheme.FreezeBrush(Color.FromRgb(6, 11, 19)),
                Foreground = WidgetTheme.BrushEmerald,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 8, 10, 8),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.5,
                Text = "[SANDBOX READY] Simulated virtual personas armed in isolated RAM.\r\n" +
                       "  • corp-bastion02.internal.example  (Ubuntu 24.04.1 LTS SSH-2.0 / CLI Shell Trap)\r\n" +
                       "  • corp-vault-gw02.internal.example (CorpVault-Gateway/4.12 Tier-0 Key Escrow HTTP Trap)\r\n" +
                       "  • smb-nas-escrow01.internal.example (SMB/RPC Shared Vault Trap)\r\n\r\n" +
                       "Waiting for inbound lateral movement probes or Canary credential replays (0 active attacker sessions)."
            };
            SurfaceThemePalette.SetExcludeFromSurfaceTint(_virtualTerminalBox, true);
            SetRow(_virtualTerminalBox, 1);
            tg.Children.Add(_virtualTerminalBox);

            termCard.Child = tg;
            SetColumn(termCard, 2);
            mid.Children.Add(termCard);

            SetRow(mid, 1);
            Children.Add(mid);
        }

        private void BuildBottomSessionsTrafficLedger()
        {
            Border botCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(8, 6, 8, 6)
            };

            Grid bg = new Grid();
            bg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            bg.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Grid hdrRow = new Grid { Margin = new Thickness(2, 0, 0, 5) };
            hdrRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdrRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock title = WidgetTheme.MakeSingleLineText(
                "HONEYPOT SANDBOX TRAFFIC, VIRTUAL ACTIONS & CANARY REPLAY LEDGER",
                11.2,
                FontWeights.Bold,
                WidgetTheme.BrushAmberBright,
                WidgetTheme.FontMono);
            title.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(title, 0);
            hdrRow.Children.Add(title);

            Button editSbxColsBtn = WidgetTheme.MakeEditColumnsButton(
                delegate { return _sessionsGrid; },
                _setFooterNotice,
                new Thickness(8, 2.5, 8, 2.5));
            editSbxColsBtn.MinHeight = 23;
            editSbxColsBtn.Margin = new Thickness(8, 0, 0, 0);
            SetColumn(editSbxColsBtn, 1);
            hdrRow.Children.Add(editSbxColsBtn);

            SetRow(hdrRow, 0);
            bg.Children.Add(hdrRow);

            _sessionsGrid = new DataGrid();
            WidgetTheme.StyleDarkDataGrid(_sessionsGrid);
            _sessionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("TIME", "DisplayTimestamp", true, 124, 170));
            _sessionsGrid.Columns.Add(MakeSandboxStateColumn("STATE", "State", 105, 155));
            _sessionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("DECOY PORT & PERSONA", "PortPersonaDisplay", true, 175, 280));
            _sessionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("VIRTUAL NODE", "VirtualNodeHostname", true, 165, 240));
            _sessionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("ATTACKER ENDPOINT", "AttackerEndpoint", true, 138, 195));
            _sessionsGrid.Columns.Add(WidgetTheme.MakeInfraCol("3-LAYER HOSTING / GEO", "AttackerInfraSummary", "AttackerInfraSummary", 155, 260));
            _sessionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("CANARY REPLAY", "MatchedCanaryId", true, 135, 235));
            _sessionsGrid.Columns.Add(WidgetTheme.MakeAutoCol("TRAFFIC", "TrafficBytesSummary", true, 120, 175));
            _sessionsGrid.Columns.Add(WidgetTheme.MakeStarCol("VIRTUAL ARTIFACTS & ACTIONS OBSERVED", "VirtualArtifactsTouched", true, 200));
            WidgetTheme.RegisterTableColumnManager(_sessionsGrid, "vault.honeypot_sessions");

            WidgetTheme.SetGridCopyNoticeHandler(_sessionsGrid, _setFooterNotice);
            _sessionsGrid.SelectionChanged += delegate { SyncSelectedSessionTranscript(); };
            AttachSessionsContextMenu();

            SetRow(_sessionsGrid, 1);
            bg.Children.Add(_sessionsGrid);

            botCard.Child = bg;
            SetRow(botCard, 2);
            Children.Add(botCard);
        }

        private void AttachSessionsContextMenu()
        {
            _sessionsGrid.MouseRightButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                DependencyObject dep = e.OriginalSource as DependencyObject;
                while (dep != null && !(dep is DataGridRow))
                {
                    dep = VisualTreeHelper.GetParent(dep);
                }
                DataGridRow dgr = dep as DataGridRow;
                if (dgr != null && dgr.Item != null) _sessionsGrid.SelectedItem = dgr.Item;

                SandboxVirtualSessionRecord row = _sessionsGrid.SelectedItem as SandboxVirtualSessionRecord;
                if (row == null) return;

                string cleanIp = row.AttackerIp;
                if (string.IsNullOrEmpty(cleanIp))
                {
                    int pt;
                    ForensicContextMenuBuilder.ExtractCleanIpAndPort(row.AttackerEndpoint, 0, out cleanIp, out pt);
                }

                ForensicContextTarget target = new ForensicContextTarget
                {
                    HeaderTitle = (row.AttackerEndpoint ?? "Sandbox Probe") + " → " + (row.VirtualNodeHostname ?? "Honeypot"),
                    HeaderSubtitle = "HONEYPOT SANDBOX · TCP/" + row.DecoyPort + " · " + (row.State ?? "CONTAINED"),
                    RemoteIp = cleanIp,
                    RemotePort = row.DecoyPort,
                    ModalOwnerWindow = Window.GetWindow(this) ?? _ownerWindow
                };

                ContextMenu cm = ForensicContextMenuBuilder.CreateUniversalMenu(_sessionsGrid, target, delegate(ContextMenu m)
                {
                    m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("HONEYPOT SANDBOX ACTIONS"));
                    m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Simulated Terminal Transcript", WidgetTheme.BrushEmerald, true, delegate
                    {
                        WidgetTheme.TrySetClipboardTextSafe(row.SimulatedTranscript ?? "");
                        if (_setFooterNotice != null) _setFooterNotice("Copied sandbox session transcript to clipboard.");
                    }));
                });
                cm.PlacementTarget = _sessionsGrid;
                cm.Placement = PlacementMode.MousePoint;
                cm.IsOpen = true;
                e.Handled = true;
            };
        }

        public HoneypotSandboxWindow OpenPopoutSandboxWindow()
        {
            if (_activePopout != null && _activePopout.IsLoaded)
            {
                _activePopout.Activate();
                return _activePopout;
            }
            _activePopout = new HoneypotSandboxWindow(_ownerWindow, _baseDir, _latestReport, _requestRefresh, _jumpToWhitePapers, _setFooterNotice);
            _activePopout.Closed += delegate { _activePopout = null; };
            _activePopout.Show();
            return _activePopout;
        }

        public void ClosePopoutIfOpen()
        {
            if (_activePopout != null)
            {
                try { _activePopout.Close(); } catch { }
                _activePopout = null;
            }
        }

        private void OpenSelectedAttackerThreeLayerInfra()
        {
            SandboxVirtualSessionRecord sel = _sessionsGrid.SelectedItem as SandboxVirtualSessionRecord;
            string ip = sel != null ? sel.AttackerIp : "";
            if (string.IsNullOrEmpty(ip) && sel != null)
            {
                int p;
                ForensicContextMenuBuilder.ExtractCleanIpAndPort(sel.AttackerEndpoint, 0, out ip, out p);
            }
            DomainInfrastructureWindow win = new DomainInfrastructureWindow(Window.GetWindow(this) ?? _ownerWindow, "", ip, "");
            win.Show();
        }

        public void ApplyOverviewReport(ThreatVaultOverviewReport rep)
        {
            if (rep == null) return;
            _latestReport = rep;

            List<DecoyPortListenerStatus> ports = rep.DecoyPorts ?? new List<DecoyPortListenerStatus>();
            int listeningCount = 0;
            int totalHits = 0;
            for (int i = 0; i < ports.Count; i++)
            {
                if ((ports[i].State ?? "").IndexOf("LISTENING", StringComparison.OrdinalIgnoreCase) >= 0)
                    listeningCount++;
                totalHits += Math.Max(0, ports[i].TotalHits);
            }

            List<SandboxVirtualSessionRecord> sessions = BuildMergedSandboxSessionList(rep);
            int liveNow = 0;
            int canaryReplays = 0;
            for (int i = 0; i < sessions.Count; i++)
            {
                if (string.Equals(sessions[i].State, "LIVE_ACTIVE", StringComparison.OrdinalIgnoreCase)) liveNow++;
                if (!string.IsNullOrEmpty(sessions[i].MatchedCanaryId) && sessions[i].MatchedCanaryId != "—") canaryReplays++;
            }
            if (sessions.Count > totalHits) totalHits = sessions.Count;

            _kpiIsolationVal.Text = listeningCount > 0 ? "ARMED · ISOLATED" : "STANDBY · RAM";
            _kpiListeningVal.Text = listeningCount.ToString(CultureInfo.InvariantCulture) + " / " + Math.Max(listeningCount, ports.Count) + " PORTS";
            _kpiLiveSessionsVal.Text = liveNow > 0 ? ("● " + liveNow + " LIVE NOW") : "0 LIVE (IDLE)";
            _kpiLiveSessionsVal.Foreground = liveNow > 0 ? WidgetTheme.BrushCrimsonBright : WidgetTheme.BrushEmerald;
            _kpiTotalTrappedVal.Text = totalHits.ToString(CultureInfo.InvariantCulture) + " TRAPPED";
            _kpiCanaryReplayVal.Text = canaryReplays.ToString(CultureInfo.InvariantCulture) + " MATCHED";

            // Rebuild listening port pills
            _virtualPortsListHost.Children.Clear();
            for (int i = 0; i < ports.Count; i++)
            {
                DecoyPortListenerStatus p = ports[i];
                bool isUp = (p.State ?? "").IndexOf("LISTENING", StringComparison.OrdinalIgnoreCase) >= 0;
                Brush acc = p.TotalHits > 0 ? WidgetTheme.BrushCrimsonBright : (isUp ? WidgetTheme.BrushEmerald : WidgetTheme.BrushTextMuted);
                Border pill = new Border
                {
                    Background = WidgetTheme.BrushInputBg,
                    BorderBrush = acc,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(4),
                    Padding = new Thickness(7, 2.5, 7, 2.5),
                    Margin = new Thickness(0, 2, 5, 2)
                };
                pill.Child = WidgetTheme.MakeSingleLineText(
                    string.Format(CultureInfo.InvariantCulture, "● TCP/{0} {1} ({2} hits)", p.Port, p.ProtocolPersona, p.TotalHits),
                    10.1,
                    FontWeights.Bold,
                    acc,
                    WidgetTheme.FontMono);
                _virtualPortsListHost.Children.Add(pill);
            }

            string prevId = (_sessionsGrid.SelectedItem as SandboxVirtualSessionRecord) != null
                ? ((SandboxVirtualSessionRecord)_sessionsGrid.SelectedItem).SessionId
                : "";
            _sessionsGrid.ItemsSource = sessions;
            if (sessions.Count > 0)
            {
                int idx = 0;
                for (int i = 0; i < sessions.Count; i++)
                {
                    if (!string.IsNullOrEmpty(prevId) && sessions[i].SessionId == prevId)
                    {
                        idx = i;
                        break;
                    }
                }
                _sessionsGrid.SelectedIndex = idx;
            }
            SyncSelectedSessionTranscript();
            RenderVirtualEnvironmentTopology();

            if (_activePopout != null && _activePopout.IsLoaded)
            {
                _activePopout.ApplyOverviewReport(rep);
            }
        }

        private static List<SandboxVirtualSessionRecord> BuildMergedSandboxSessionList(ThreatVaultOverviewReport rep)
        {
            List<SandboxVirtualSessionRecord> list = new List<SandboxVirtualSessionRecord>();
            if (rep.SandboxSessions != null && rep.SandboxSessions.Count > 0)
            {
                list.AddRange(rep.SandboxSessions);
            }

            // Also synthesize historical view rows from recorded DECOY_PORT_SANDBOX incidents if not already in live RAM ring buffer
            if (rep.Incidents != null && list.Count == 0)
            {
                for (int i = 0; i < rep.Incidents.Count; i++)
                {
                    DeceptionIncidentEventRecord inc = rep.Incidents[i];
                    if (inc == null || !string.Equals(inc.SourceKind, "DECOY_PORT_SANDBOX", StringComparison.OrdinalIgnoreCase))
                        continue;

                    string cleanIp;
                    int cleanPort;
                    ForensicContextMenuBuilder.ExtractCleanIpAndPort(inc.AttackerIpOrAccount, 0, out cleanIp, out cleanPort);

                    int decoyPort = 2323;
                    string art = inc.TargetArtifact ?? "";
                    if (art.Contains("2222")) decoyPort = 2222;
                    else if (art.Contains("8088")) decoyPort = 8088;
                    else if (art.Contains("4445")) decoyPort = 4445;

                    string vHost = decoyPort == 8088
                        ? "corp-vault-gw02.internal.example"
                        : (decoyPort == 4445 ? "smb-nas-escrow01.internal.example" : "corp-bastion02.internal.example");

                    StringBuilder tr = new StringBuilder();
                    tr.AppendLine("[" + (inc.TimestampUtcIso ?? "") + "] CONTAINED HONEYPOT SANDBOX INCIDENT: " + (inc.IncidentId ?? ""));
                    tr.AppendLine("Target Virtual Persona : " + (inc.TargetArtifact ?? "Isolated Decoy Sandbox"));
                    tr.AppendLine("Virtual Hostname       : " + vHost + " (Ubuntu 24.04.1 LTS / Isolated RAM)");
                    tr.AppendLine("Attacker Endpoint      : " + (inc.AttackerIpOrAccount ?? "—") + " (" + (inc.AttackerGeoSummary ?? "—") + ")");
                    tr.AppendLine("Client Auth / Banner   : " + (inc.CulpritProcessOrBanner ?? "—"));
                    tr.AppendLine("Matched Canary Token   : " + (inc.MatchedCanaryId ?? "—"));
                    tr.AppendLine("------------------------------------------------------------------------");
                    string rawCmds = inc.CapturedCommandsOrAction ?? "";
                    string[] splitCmds = rawCmds.Split(new string[] { " | " }, StringSplitOptions.RemoveEmptyEntries);
                    for (int c = 0; c < splitCmds.Length; c++)
                    {
                        tr.AppendLine("svc_bastion@" + vHost.Split('.')[0] + ":~$ " + splitCmds[c].TrimStart('$', ' '));
                        if (splitCmds[c].IndexOf("whoami", StringComparison.OrdinalIgnoreCase) >= 0)
                            tr.AppendLine("svc_bastion");
                        else if (splitCmds[c].IndexOf("wget", StringComparison.OrdinalIgnoreCase) >= 0 || splitCmds[c].IndexOf("curl", StringComparison.OrdinalIgnoreCase) >= 0)
                            tr.AppendLine("Resolving outbound proxy... failed: Egress restricted by Tier-0 Bastion Policy. [Payload Defanged & Sealed to Malware Vault]");
                    }
                    tr.AppendLine("[CONTAINED] Zero real host filesystem, registry, or OS handles exposed.");

                    list.Add(new SandboxVirtualSessionRecord
                    {
                        SessionId = inc.IncidentId ?? ("SBX-" + i),
                        StartedUtcIso = inc.TimestampUtcIso,
                        LastActivityUtcIso = inc.TimestampUtcIso,
                        DecoyPort = decoyPort,
                        VirtualPersona = inc.TargetArtifact ?? "Decoy Port Sandbox",
                        VirtualNodeHostname = vHost,
                        State = "CONTAINED_CLOSED",
                        AttackerIp = cleanIp,
                        AttackerPort = cleanPort,
                        AttackerEndpoint = inc.AttackerIpOrAccount ?? "—",
                        MatchedCanaryId = inc.MatchedCanaryId ?? "—",
                        BytesReceived = Math.Max(64, rawCmds.Length * 3),
                        BytesSentSimulated = 318,
                        ActionCount = Math.Max(1, splitCmds.Length),
                        VirtualArtifactsTouched = !string.IsNullOrEmpty(rawCmds) ? rawCmds : "TCP Sandbox Probe",
                        SimulatedTranscript = tr.ToString()
                    });
                }
            }
            return list;
        }

        private void SyncSelectedSessionTranscript()
        {
            SandboxVirtualSessionRecord sel = _sessionsGrid.SelectedItem as SandboxVirtualSessionRecord;
            if (sel == null)
            {
                _consoleHeaderTitle.Text = "VIRTUAL SHELL & PROTOCOL INTERACTION WATCH (IDLE · LISTENING)";
                _consoleInfraBadge.Text = "0 trapped attacker sessions recorded — virtual personas are armed and listening in isolated RAM";
                return;
            }

            _consoleHeaderTitle.Text = string.Format(
                CultureInfo.InvariantCulture,
                "VIRTUAL CONSOLE · {0} ← {1} [{2}]",
                sel.VirtualNodeHostname ?? "corp-bastion02",
                sel.AttackerEndpoint ?? "—",
                sel.State ?? "CONTAINED");

            string infraText = sel.AttackerInfraSummary;
            if (!string.IsNullOrEmpty(sel.MatchedCanaryId) && sel.MatchedCanaryId != "—")
            {
                infraText = "⚠ CANARY REPLAY: " + sel.MatchedCanaryId + "  ·  Hosting: " + infraText;
                _consoleInfraBadge.Foreground = WidgetTheme.BrushCrimsonBright;
            }
            else
            {
                _consoleInfraBadge.Foreground = WidgetTheme.BrushCyan;
            }
            _consoleInfraBadge.Text = infraText;
            _virtualTerminalBox.Text = sel.SimulatedTranscript ?? "";
        }

        private void RenderVirtualEnvironmentTopology()
        {
            if (_virtualEnvDiagramCanvas == null) return;
            _virtualEnvDiagramCanvas.Children.Clear();

            double w = _virtualEnvDiagramCanvas.ActualWidth;
            double h = _virtualEnvDiagramCanvas.ActualHeight;
            if (w < 120) w = 520;
            if (h < 90) h = 148;

            SandboxVirtualSessionRecord active = _sessionsGrid != null ? (_sessionsGrid.SelectedItem as SandboxVirtualSessionRecord) : null;
            bool hasHit = active != null;

            // Left: Inbound Attacker / Probe Gate
            Rect gateR = new Rect(12, Math.Max(12, (h * 0.5) - 27), Math.Min(138, w * 0.25), 54);
            DrawVirtualNodeCard(
                _virtualEnvDiagramCanvas,
                gateR,
                hasHit ? (active.AttackerEndpoint ?? "PROBE") : "INBOUND PERIMETER",
                hasHit ? "TRAPPED IN SANDBOX" : "DECOY PORTS ARMED",
                hasHit ? WidgetTheme.BrushCrimsonBright : WidgetTheme.BrushCyan,
                hasHit ? WidgetTheme.FreezeBrush(Color.FromRgb(38, 12, 22)) : WidgetTheme.FreezeBrush(Color.FromRgb(12, 24, 38)));

            // Center: 3 Emulated Virtual Personas inside Isolated RAM Cage
            double midX = Math.Round(w * 0.34);
            double midW = Math.Round(Math.Min(185, w * 0.33));
            double stepY = Math.Max(34.0, (h - 10.0) / 3.0);

            string[] vNodes = new string[]
            {
                "corp-bastion02 (SSH/CLI)",
                "corp-vault-gw02 (HTTP 401)",
                "smb-nas-escrow01 (SMB)"
            };
            string[] vSubs = new string[]
            {
                "Ubuntu 24.04 · Fake PAM Shell",
                "Tier-0 Key Escrow API Trap",
                "Decoy Share & Canary Monitor"
            };

            Rect[] midRects = new Rect[3];
            for (int i = 0; i < 3; i++)
            {
                double ry = 6.0 + (i * stepY);
                midRects[i] = new Rect(midX, ry, midW, Math.Min(34, stepY - 4));
                bool isTarget = hasHit && (
                    (i == 0 && (active.DecoyPort == 2222 || active.DecoyPort == 2323)) ||
                    (i == 1 && active.DecoyPort == 8088) ||
                    (i == 2 && active.DecoyPort == 4445));
                Brush br = isTarget ? WidgetTheme.BrushCrimsonBright : WidgetTheme.BrushRoyalPurpleOutline;
                DrawCurve(_virtualEnvDiagramCanvas, new Point(gateR.Right, gateR.Top + 27), new Point(midRects[i].Left, midRects[i].Top + (midRects[i].Height * 0.5)), br, isTarget ? 2.0 : 1.2);
                DrawVirtualNodeCard(
                    _virtualEnvDiagramCanvas,
                    midRects[i],
                    vNodes[i],
                    vSubs[i],
                    br,
                    isTarget ? WidgetTheme.FreezeBrush(Color.FromRgb(35, 14, 34)) : WidgetTheme.FreezeBrush(Color.FromRgb(20, 15, 36)));
            }

            // Right: Virtual Decoy Filesystem + Zero-Host Airgap Wall
            double rightX = Math.Round(w * 0.73);
            double rightW = Math.Max(105, w - rightX - 10);
            Rect vfsR = new Rect(rightX, 10, rightW, Math.Max(42, (h * 0.46) - 8));
            Rect wallR = new Rect(rightX, Math.Max(58, (h * 0.54)), rightW, Math.Max(38, (h * 0.42) - 8));

            for (int i = 0; i < 3; i++)
            {
                DrawCurve(_virtualEnvDiagramCanvas, new Point(midRects[i].Right, midRects[i].Top + (midRects[i].Height * 0.5)), new Point(vfsR.Left, vfsR.Top + (vfsR.Height * 0.5)), WidgetTheme.BrushAmberBright, 1.2);
            }

            DrawVirtualNodeCard(
                _virtualEnvDiagramCanvas,
                vfsR,
                "VIRTUAL BAIT FS",
                "vault_tokens.env · .ssh",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.FreezeBrush(Color.FromRgb(28, 22, 12)));

            DrawVirtualNodeCard(
                _virtualEnvDiagramCanvas,
                wallR,
                "HOST OS AIRGAP",
                "✓ 0 Real Handles Exposed",
                WidgetTheme.BrushEmerald,
                WidgetTheme.FreezeBrush(Color.FromRgb(11, 29, 23)));
        }

        private static void DrawVirtualNodeCard(Canvas c, Rect r, string title, string sub, Brush border, Brush bg)
        {
            Border b = new Border
            {
                Width = r.Width,
                Height = r.Height,
                Background = bg,
                BorderBrush = border,
                BorderThickness = new Thickness(1.3),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(6, 2, 6, 2)
            };
            StackPanel sp = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            sp.Children.Add(WidgetTheme.MakeSingleLineText(title, 9.8, FontWeights.Bold, WidgetTheme.BrushSoftWhite, WidgetTheme.FontMono));
            if (r.Height >= 31)
            {
                sp.Children.Add(WidgetTheme.MakeSingleLineText(sub, 8.6, FontWeights.SemiBold, border, WidgetTheme.FontUi));
            }
            b.Child = sp;
            Canvas.SetLeft(b, r.Left);
            Canvas.SetTop(b, r.Top);
            c.Children.Add(b);
        }

        private static void DrawCurve(Canvas c, Point a, Point b, Brush stroke, double thick)
        {
            double ctrl = Math.Max(14.0, Math.Abs(b.X - a.X) * 0.42);
            PathFigure pf = new PathFigure { StartPoint = a, IsClosed = false };
            pf.Segments.Add(new BezierSegment(new Point(a.X + ctrl, a.Y), new Point(b.X - ctrl, b.Y), b, true));
            PathGeometry pg = new PathGeometry();
            pg.Figures.Add(pf);
            c.Children.Add(new System.Windows.Shapes.Path { Data = pg, Stroke = stroke, StrokeThickness = thick, Opacity = 0.88 });
        }

        private static Border MakeKpiCell(int col, string caption, string initVal, Brush accent, out TextBlock valOut)
        {
            Border b = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(9, 4, 9, 4),
                Margin = new Thickness(col == 0 ? 0 : 6, 0, 0, 0)
            };
            StackPanel sp = new StackPanel();
            sp.Children.Add(WidgetTheme.MakeSingleLineText(caption, 9.2, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono));
            valOut = WidgetTheme.MakeSingleLineText(initVal, 12.6, FontWeights.ExtraBold, accent, WidgetTheme.FontMono);
            valOut.Margin = new Thickness(0, 1, 0, 0);
            sp.Children.Add(valOut);
            b.Child = sp;
            SetColumn(b, col);
            return b;
        }

        private static DataGridTextColumn MakeSandboxStateColumn(string header, string path, double minW, double maxW)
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
    }

    /// <summary>
    /// Dedicated modeless floating Honeypot Sandbox Display Window (ENTERPRISE Tier 3+ Only).
    /// Framed in Deep Royal Purple (#7C3AED) and auto-synced every 4 seconds so analysts can watch
    /// simulated virtual honeypot environment traffic and contained attacker sessions live.
    /// </summary>
    public sealed class HoneypotSandboxWindow : Window
    {
        private readonly HoneypotSandboxMonitorControl _monitor;
        private readonly DispatcherTimer _syncTimer;

        public HoneypotSandboxWindow(
            Window owner,
            string baseDir,
            ThreatVaultOverviewReport initialReport,
            Action requestRefresh,
            Action jumpToWhitePapers,
            Action<string> setFooterNotice)
        {
            Title = "WinSecurePC — Simulated Honeypot Sandbox Environment Monitor";
            Owner = null;
            ShowInTaskbar = true;
            WindowStyle = WindowStyle.None;
            ResizeMode = ResizeMode.CanResizeWithGrip;
            Background = WidgetTheme.BrushWindowBg;
            Width = 1180;
            Height = 720;
            MinWidth = 780;
            MinHeight = 480;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;

            WindowChrome.SetWindowChrome(this, new WindowChrome
            {
                CaptionHeight = 0,
                CornerRadius = new CornerRadius(10),
                GlassFrameThickness = new Thickness(0),
                ResizeBorderThickness = new Thickness(6),
                UseAeroCaptionButtons = false
            });

            if (!string.IsNullOrEmpty(baseDir))
            {
                try
                {
                    string ico = System.IO.Path.Combine(baseDir, "assets", "winsecurepc.ico");
                    if (File.Exists(ico))
                    {
                        BitmapImage bi = new BitmapImage();
                        bi.BeginInit();
                        bi.CacheOption = BitmapCacheOption.OnLoad;
                        bi.UriSource = new Uri(ico, UriKind.Absolute);
                        bi.EndInit();
                        bi.Freeze();
                        Icon = bi;
                    }
                }
                catch { }
            }

            Border outer = new Border
            {
                Background = WidgetTheme.BrushWindowBg,
                BorderBrush = WidgetTheme.BrushRoyalPurpleOutline,
                BorderThickness = new Thickness(2.2),
                CornerRadius = new CornerRadius(10)
            };

            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Border hdr = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, 0, 1),
                CornerRadius = new CornerRadius(10, 10, 0, 0),
                Padding = new Thickness(12, 8, 10, 8)
            };
            hdr.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (e.LeftButton == MouseButtonState.Pressed)
                {
                    try { DragMove(); } catch { }
                }
            };

            Grid hg = new Grid();
            hg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel titleRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Border badge = new Border
            {
                Background = WidgetTheme.BrushRoyalPurpleDim,
                BorderBrush = WidgetTheme.BrushRoyalPurpleOutline,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(7, 2, 7, 2),
                Margin = new Thickness(0, 0, 10, 0),
                Child = WidgetTheme.MakeSingleLineText("● ENTERPRISE HONEYPOT SANDBOX", 10.2, FontWeights.Bold, WidgetTheme.BrushSoftWhite, WidgetTheme.FontMono)
            };
            titleRow.Children.Add(badge);
            titleRow.Children.Add(WidgetTheme.MakeSingleLineText(
                "Simulated Virtual Environment, Decoy Personas & Live Attacker Traffic Watch",
                12.5,
                FontWeights.Bold,
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.FontUi));
            Grid.SetColumn(titleRow, 0);
            hg.Children.Add(titleRow);

            StackPanel winBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Button syncBtn = WidgetTheme.MakeTacticalButton("↻ Sync", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(9, 3, 9, 3));
            syncBtn.Margin = new Thickness(0, 0, 6, 0);
            syncBtn.Click += delegate { if (requestRefresh != null) requestRefresh(); };
            winBtns.Children.Add(syncBtn);

            Button closeBtn = WidgetTheme.MakeTacticalButton("X", WidgetTheme.BrushCrimson, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(9, 3, 9, 3));
            closeBtn.Click += delegate { Close(); };
            winBtns.Children.Add(closeBtn);
            Grid.SetColumn(winBtns, 1);
            hg.Children.Add(winBtns);

            hdr.Child = hg;
            Grid.SetRow(hdr, 0);
            root.Children.Add(hdr);

            _monitor = new HoneypotSandboxMonitorControl(this, baseDir, true, requestRefresh, jumpToWhitePapers, setFooterNotice)
            {
                Margin = new Thickness(10, 8, 10, 10)
            };
            Grid.SetRow(_monitor, 1);
            root.Children.Add(_monitor);

            outer.Child = root;
            Content = outer;

            if (initialReport != null)
            {
                _monitor.ApplyOverviewReport(initialReport);
            }

            _syncTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher);
            _syncTimer.Interval = TimeSpan.FromSeconds(4.0);
            _syncTimer.Tick += delegate
            {
                if (requestRefresh != null) requestRefresh();
            };
            Loaded += delegate { _syncTimer.Start(); };
            Closed += delegate { _syncTimer.Stop(); };
        }

        public void ApplyOverviewReport(ThreatVaultOverviewReport rep)
        {
            if (_monitor != null && rep != null)
            {
                _monitor.ApplyOverviewReport(rep);
            }
        }

        public void SetParkedWhileConsoleLocked(bool parked)
        {
            if (parked)
            {
                if (_syncTimer != null) _syncTimer.Stop();
            }
            else if (IsLoaded)
            {
                if (_syncTimer != null && !_syncTimer.IsEnabled) _syncTimer.Start();
            }
        }
    }
}
