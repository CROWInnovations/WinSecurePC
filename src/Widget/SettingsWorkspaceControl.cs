using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    /// <summary>
    /// Dedicated Settings & High-Efficiency Software Logs Manager Deck (SecurePC v2.4.3 parity):
    /// - Manages WinSecurePC internal software log max file size (10..250 MB), retention timeframe (14..365 Days),
    ///   archive generations (7..90), immediate Gzip compression (.gz), optional JSONL Mirror Files, and
    ///   automatic localhost (127.0.0.1 / ::1) chatter suppression,
    /// - 1-click "Save Policy" and "↻ Rotate & Prune Now",
    /// - Interactive 7-stream inventory list + full-height live internal log viewer with instant line filtering.
    /// </summary>
    public sealed class SettingsWorkspaceControl : Grid
    {
        private sealed class OptionItem
        {
            public int Value;
            public string Label;
            public override string ToString() { return Label; }
        }

        private readonly string _baseDir;
        private readonly Action<string> _requestLoadStream;
        private readonly Action<SoftwareLogPolicyConfig, string> _requestSavePolicy;
        private readonly Action<string> _requestRotateNow;
        private readonly Action<string> _setFooterNotice;

        private TextBlock _policySummaryBadge;
        private TextBlock _footprintSummaryText;
        private ComboBox _maxMbCombo;
        private ComboBox _retentionDaysCombo;
        private ComboBox _rotationsCombo;
        private CheckBox _chkCompress;
        private CheckBox _chkJsonlMirror;
        private CheckBox _chkSuppressLoopback;

        private StackPanel _streamListStack;
        private TextBlock _viewerFileTitle;
        private TextBlock _viewerFileSub;
        private TextBox _lineFilterBox;
        private TextBox _logViewerBox;

        private string _selectedStreamFile = "winsecurepc-app.log";
        private List<string> _rawTailLines = new List<string>();
        private bool _suppressPolicySync;

        public string SelectedStreamFile
        {
            get { return _selectedStreamFile; }
        }

        public SettingsWorkspaceControl(
            string baseDir,
            Action<string> requestLoadStream,
            Action<SoftwareLogPolicyConfig, string> requestSavePolicy,
            Action<string> requestRotateNow,
            Action<string> setFooterNotice)
        {
            _baseDir = string.IsNullOrEmpty(baseDir) ? AppDomain.CurrentDomain.BaseDirectory : baseDir;
            _requestLoadStream = requestLoadStream;
            _requestSavePolicy = requestSavePolicy;
            _requestRotateNow = requestRotateNow;
            _setFooterNotice = setFooterNotice;

            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            BuildSectionHeader();
            BuildPolicyToolbar();
            BuildSplitStreamsAndViewer();
        }

        private void BuildSectionHeader()
        {
            Border hdrBar = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 0, 0, 6)
            };

            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock titleTb = WidgetTheme.MakeSingleLineText(
                "WINSECUREPC SOFTWARE LOGS & RETENTION POLICY",
                10.8,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            titleTb.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(titleTb, 0);
            g.Children.Add(titleTb);

            TextBlock sub = WidgetTheme.MakeSingleLineText(
                "Internal WinSecurePC logs (excludes OS Event Logs)",
                10.3,
                FontWeights.Normal,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontUi);
            sub.VerticalAlignment = VerticalAlignment.Center;
            sub.Margin = new Thickness(10, 0, 14, 0);
            SetColumn(sub, 1);
            g.Children.Add(sub);

            _footprintSummaryText = WidgetTheme.MakeSingleLineText(
                "",
                10.1,
                FontWeights.SemiBold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            _footprintSummaryText.VerticalAlignment = VerticalAlignment.Center;
            _footprintSummaryText.Margin = new Thickness(0, 0, 10, 0);
            SetColumn(_footprintSummaryText, 2);
            g.Children.Add(_footprintSummaryText);

            Border polPill = new Border
            {
                Background = WidgetTheme.BrushEmeraldDim,
                BorderBrush = WidgetTheme.BrushEmerald,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2, 8, 2),
                VerticalAlignment = VerticalAlignment.Center
            };
            _policySummaryBadge = WidgetTheme.MakeSingleLineText(
                "MAX 50 MB · 90-DAY ROLLOVER · 14 ARCHIVES",
                9.8,
                FontWeights.Bold,
                WidgetTheme.BrushEmerald,
                WidgetTheme.FontMono);
            polPill.Child = _policySummaryBadge;
            SetColumn(polPill, 3);
            g.Children.Add(polPill);

            hdrBar.Child = g;
            SetRow(hdrBar, 0);
            Children.Add(hdrBar);
        }

        private void BuildPolicyToolbar()
        {
            Border polBar = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 0, 0, 7)
            };

            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            WrapPanel leftOpts = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };

            leftOpts.Children.Add(MakeFieldLabel("Max File Size"));
            _maxMbCombo = MakeOptionCombo(new OptionItem[]
            {
                new OptionItem { Value = 10, Label = "10 MB" },
                new OptionItem { Value = 25, Label = "25 MB" },
                new OptionItem { Value = 50, Label = "50 MB (Default)" },
                new OptionItem { Value = 100, Label = "100 MB" },
                new OptionItem { Value = 250, Label = "250 MB" }
            }, 122, "Proactive in-daemon file size rollover threshold per log stream");
            leftOpts.Children.Add(_maxMbCombo);

            leftOpts.Children.Add(MakeFieldLabel("Rollover Timeframe"));
            _retentionDaysCombo = MakeOptionCombo(new OptionItem[]
            {
                new OptionItem { Value = 14, Label = "14 Days" },
                new OptionItem { Value = 30, Label = "30 Days" },
                new OptionItem { Value = 60, Label = "60 Days" },
                new OptionItem { Value = 90, Label = "90 Days (Default)" },
                new OptionItem { Value = 180, Label = "180 Days" },
                new OptionItem { Value = 365, Label = "365 Days" }
            }, 130, "Automatically prune rotated log archives older than this retention window");
            leftOpts.Children.Add(_retentionDaysCombo);

            leftOpts.Children.Add(MakeFieldLabel("Archive Generations"));
            _rotationsCombo = MakeOptionCombo(new OptionItem[]
            {
                new OptionItem { Value = 7, Label = "7 Archives" },
                new OptionItem { Value = 14, Label = "14 Archives" },
                new OptionItem { Value = 30, Label = "30 Archives" },
                new OptionItem { Value = 90, Label = "90 Archives" }
            }, 106, "Maximum rotated archive files retained per stream");
            leftOpts.Children.Add(_rotationsCombo);

            _chkCompress = WidgetTheme.MakeColoredCheckBox("Gzip Archives", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushTextPrimary);
            _chkCompress.IsChecked = true;
            _chkCompress.Margin = new Thickness(6, 2, 12, 2);
            _chkCompress.ToolTip = "Immediately compress rotated WinSecurePC log archives with GZip (.gz) (~95% storage savings)";
            leftOpts.Children.Add(_chkCompress);

            _chkJsonlMirror = WidgetTheme.MakeColoredCheckBox("JSONL Mirror Files", WidgetTheme.BrushAmber, WidgetTheme.BrushAmberDim, WidgetTheme.BrushTextSecondary);
            _chkJsonlMirror.IsChecked = false;
            _chkJsonlMirror.Margin = new Thickness(0, 2, 12, 2);
            _chkJsonlMirror.ToolTip = "Also write duplicate .mirror.jsonl category files alongside compact .log streams (off by default to prevent 2x write amplification)";
            leftOpts.Children.Add(_chkJsonlMirror);

            _chkSuppressLoopback = WidgetTheme.MakeColoredCheckBox("Filter Loopback", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushTextSecondary);
            _chkSuppressLoopback.IsChecked = true;
            _chkSuppressLoopback.Margin = new Thickness(0, 2, 6, 2);
            _chkSuppressLoopback.ToolTip = "Filter internal 127.0.0.1 / ::1 loopback chatter out of connection streams unless BLOCKED";
            leftOpts.Children.Add(_chkSuppressLoopback);

            SetColumn(leftOpts, 0);
            g.Children.Add(leftOpts);

            StackPanel actions = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };

            Button saveBtn = WidgetTheme.MakeTacticalButton("Save Policy", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 3, 10, 3));
            saveBtn.Margin = new Thickness(6, 0, 5, 0);
            saveBtn.ToolTip = "Persist log retention, Gzip & mirror policy to data/log-policy.json";
            saveBtn.Click += delegate { OnSavePolicyClicked(); };
            actions.Children.Add(saveBtn);

            Button rotateBtn = WidgetTheme.MakeTacticalButton("↻ Rotate & Prune Now", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(10, 3, 10, 3));
            rotateBtn.Margin = new Thickness(0, 0, 5, 0);
            rotateBtn.ToolTip = "Execute immediate software log rollover, Gzip compression, and expired archive pruning";
            rotateBtn.Click += delegate
            {
                if (_requestRotateNow != null) _requestRotateNow(_selectedStreamFile);
            };
            actions.Children.Add(rotateBtn);

            Button openFolderBtn = WidgetTheme.MakeTacticalButton("Open Folder", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(9, 3, 9, 3));
            openFolderBtn.ToolTip = "Open local WinSecurePC logs directory in Explorer";
            openFolderBtn.Click += delegate
            {
                try
                {
                    string logDir = Path.Combine(_baseDir, "logs");
                    if (Directory.Exists(logDir))
                    {
                        Process.Start("explorer.exe", "\"" + logDir + "\"");
                    }
                }
                catch { }
            };
            actions.Children.Add(openFolderBtn);

            SetColumn(actions, 1);
            g.Children.Add(actions);

            polBar.Child = g;
            SetRow(polBar, 1);
            Children.Add(polBar);
        }

        private void BuildSplitStreamsAndViewer()
        {
            Grid split = new Grid();
            split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(350), MinWidth = 260 });
            split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 340 });

            // Left: 7-Stream Inventory List
            Border listCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                ClipToBounds = true
            };
            ScrollViewer listScroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
            };
            _streamListStack = new StackPanel();
            listScroll.Content = _streamListStack;
            listCard.Child = listScroll;
            SetColumn(listCard, 0);
            split.Children.Add(listCard);

            // Right: Live Internal Log Tail Viewer
            Border viewerCard = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                ClipToBounds = true
            };

            Grid vGrid = new Grid();
            vGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            vGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Border vHdr = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(10, 5, 10, 5)
            };
            Grid vhGrid = new Grid();
            vhGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            vhGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel titleRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _viewerFileTitle = WidgetTheme.MakeSingleLineText("winsecurepc-app.log", 11.2, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            titleRow.Children.Add(_viewerFileTitle);

            _viewerFileSub = WidgetTheme.MakeSingleLineText("Internal App & Service Events", 10.5, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            _viewerFileSub.Margin = new Thickness(8, 0, 0, 0);
            titleRow.Children.Add(_viewerFileSub);
            SetColumn(titleRow, 0);
            vhGrid.Children.Add(titleRow);

            StackPanel toolsRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _lineFilterBox = new TextBox
            {
                Width = 175,
                MinHeight = 23,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(6, 2, 6, 2),
                Margin = new Thickness(0, 0, 5, 0),
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.0,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = "Filter displayed log lines in real time..."
            };
            _lineFilterBox.TextChanged += delegate { RenderFilteredTailLines(); };
            toolsRow.Children.Add(_lineFilterBox);

            Button copyBtn = WidgetTheme.MakeTacticalButton("Copy", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            copyBtn.Margin = new Thickness(0, 0, 4, 0);
            copyBtn.Click += delegate
            {
                try
                {
                    Clipboard.SetText(_logViewerBox.Text ?? "");
                    if (_setFooterNotice != null) _setFooterNotice("Copied visible " + _selectedStreamFile + " lines to clipboard.");
                }
                catch { }
            };
            toolsRow.Children.Add(copyBtn);

            Button refreshBtn = WidgetTheme.MakeTacticalButton("Refresh", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            refreshBtn.Click += delegate
            {
                if (_requestLoadStream != null) _requestLoadStream(_selectedStreamFile);
            };
            toolsRow.Children.Add(refreshBtn);

            SetColumn(toolsRow, 1);
            vhGrid.Children.Add(toolsRow);
            vHdr.Child = vhGrid;
            SetRow(vHdr, 0);
            vGrid.Children.Add(vHdr);

            _logViewerBox = new TextBox
            {
                IsReadOnly = true,
                BorderThickness = new Thickness(0),
                Background = Brushes.Transparent,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.2,
                Padding = new Thickness(10, 8, 10, 8),
                TextWrapping = TextWrapping.Wrap,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
            };
            SetRow(_logViewerBox, 1);
            vGrid.Children.Add(_logViewerBox);

            viewerCard.Child = vGrid;
            SetColumn(viewerCard, 2);
            split.Children.Add(viewerCard);

            SetRow(split, 2);
            Children.Add(split);
        }

        private static TextBlock MakeFieldLabel(string text)
        {
            TextBlock tb = WidgetTheme.MakeSingleLineText(text, 10.6, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            tb.Margin = new Thickness(0, 0, 5, 0);
            return tb;
        }

        private static ComboBox MakeOptionCombo(OptionItem[] options, double width, string tooltip)
        {
            ComboBox cb = WidgetTheme.MakeDarkComboBox(false, tooltip);
            cb.Width = width;
            cb.MinHeight = 24;
            cb.Margin = new Thickness(0, 0, 10, 0);
            for (int i = 0; i < options.Length; i++)
            {
                cb.Items.Add(options[i]);
            }
            cb.SelectedIndex = 0;
            return cb;
        }

        private static void SelectComboValue(ComboBox cb, int value)
        {
            if (cb == null) return;
            for (int i = 0; i < cb.Items.Count; i++)
            {
                OptionItem opt = cb.Items[i] as OptionItem;
                if (opt != null && opt.Value == value)
                {
                    cb.SelectedIndex = i;
                    return;
                }
            }
        }

        private static int GetSelectedComboValue(ComboBox cb, int fallback)
        {
            if (cb == null) return fallback;
            OptionItem opt = cb.SelectedItem as OptionItem;
            return opt != null ? opt.Value : fallback;
        }

        private void OnSavePolicyClicked()
        {
            if (_suppressPolicySync || _requestSavePolicy == null) return;
            SoftwareLogPolicyConfig cfg = new SoftwareLogPolicyConfig
            {
                MaxSizeMb = GetSelectedComboValue(_maxMbCombo, 50),
                RetentionDays = GetSelectedComboValue(_retentionDaysCombo, 90),
                MaxRotations = GetSelectedComboValue(_rotationsCombo, 14),
                CompressArchives = _chkCompress.IsChecked == true,
                WriteJsonlMirror = _chkJsonlMirror.IsChecked == true,
                SuppressLoopbackNoise = _chkSuppressLoopback.IsChecked == true
            };
            _requestSavePolicy(cfg, _selectedStreamFile);
        }

        public void ApplyReport(SoftwareLogsOverviewReport rep)
        {
            if (rep == null) return;
            _suppressPolicySync = true;
            try
            {
                SoftwareLogPolicyConfig p = rep.Policy ?? new SoftwareLogPolicyConfig();
                _policySummaryBadge.Text = string.Format("MAX {0} MB · {1}-DAY ROLLOVER · {2} ARCHIVES",
                    p.MaxSizeMb, p.RetentionDays, p.MaxRotations);
                _footprintSummaryText.Text = rep.TotalFootprintSummary ?? "";

                SelectComboValue(_maxMbCombo, p.MaxSizeMb);
                SelectComboValue(_retentionDaysCombo, p.RetentionDays);
                SelectComboValue(_rotationsCombo, p.MaxRotations);
                _chkCompress.IsChecked = p.CompressArchives;
                _chkJsonlMirror.IsChecked = p.WriteJsonlMirror;
                _chkSuppressLoopback.IsChecked = p.SuppressLoopbackNoise;
            }
            finally
            {
                _suppressPolicySync = false;
            }

            if (!string.IsNullOrEmpty(rep.SelectedFileName))
            {
                _selectedStreamFile = rep.SelectedFileName;
            }

            RebuildStreamInventory(rep.Streams ?? new List<SoftwareLogStreamInfo>(), rep.Policy != null ? rep.Policy.MaxSizeMb : 50);

            _rawTailLines = rep.TailLines ?? new List<string>();
            _viewerFileTitle.Text = rep.SelectedFileName ?? _selectedStreamFile;
            _viewerFileSub.Text = string.Format("{0} ({1} line{2})",
                rep.SelectedTitle ?? "Log Stream",
                _rawTailLines.Count,
                _rawTailLines.Count == 1 ? "" : "s");
            RenderFilteredTailLines();
        }

        private void RebuildStreamInventory(List<SoftwareLogStreamInfo> streams, int maxMbCap)
        {
            _streamListStack.Children.Clear();
            long maxBytes = Math.Max(1024L * 1024L, (long)maxMbCap * 1024L * 1024L);

            for (int i = 0; i < streams.Count; i++)
            {
                SoftwareLogStreamInfo s = streams[i];
                bool isSelected = string.Equals(s.FileName, _selectedStreamFile, StringComparison.OrdinalIgnoreCase);

                Border item = new Border
                {
                    Background = isSelected ? WidgetTheme.BrushRowSelectBg : Brushes.Transparent,
                    BorderBrush = isSelected ? WidgetTheme.BrushCyan : WidgetTheme.BrushBorder,
                    BorderThickness = isSelected ? new Thickness(3, 0, 0, 1) : new Thickness(0, 0, 0, 1),
                    Padding = new Thickness(isSelected ? 8 : 11, 7, 10, 7),
                    Cursor = Cursors.Hand,
                    ToolTip = s.Description
                };

                string capturedFile = s.FileName;
                item.MouseLeftButtonDown += delegate(object sender, MouseButtonEventArgs e)
                {
                    e.Handled = true;
                    _selectedStreamFile = capturedFile;
                    if (_requestLoadStream != null) _requestLoadStream(capturedFile);
                };

                StackPanel col = new StackPanel();

                Grid topRow = new Grid();
                topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                StackPanel nameRow = new StackPanel { Orientation = Orientation.Horizontal };
                nameRow.Children.Add(WidgetTheme.MakeSingleLineText(s.Title, 11.3, FontWeights.Bold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi));
                TextBlock fnTxt = WidgetTheme.MakeSingleLineText(" " + s.FileName, 10.2, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
                nameRow.Children.Add(fnTxt);
                SetColumn(nameRow, 0);
                topRow.Children.Add(nameRow);

                TextBlock sizeTxt = WidgetTheme.MakeSingleLineText(s.ActiveSizeText, 10.6, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
                SetColumn(sizeTxt, 1);
                topRow.Children.Add(sizeTxt);
                col.Children.Add(topRow);

                // Thin proportional fill bar
                double ratio = WidgetTheme.ClampSafe(s.ActiveBytes / (double)maxBytes, 0.015, 1.0);
                Border barTrack = new Border
                {
                    Height = 3.5,
                    Background = WidgetTheme.BrushInputBg,
                    CornerRadius = new CornerRadius(2),
                    Margin = new Thickness(0, 4, 0, 4),
                    ClipToBounds = true
                };
                Grid barFillGrid = new Grid();
                barFillGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(ratio, GridUnitType.Star) });
                barFillGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(Math.Max(0.0, 1.0 - ratio), GridUnitType.Star) });
                Border fill = new Border { Background = WidgetTheme.BrushEmerald, CornerRadius = new CornerRadius(2) };
                SetColumn(fill, 0);
                barFillGrid.Children.Add(fill);
                barTrack.Child = barFillGrid;
                col.Children.Add(barTrack);

                Grid subRow = new Grid();
                subRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                subRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                TextBlock archTxt = WidgetTheme.MakeSingleLineText(s.ArchiveSummaryText, 9.8, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
                SetColumn(archTxt, 0);
                subRow.Children.Add(archTxt);

                TextBlock updTxt = WidgetTheme.MakeSingleLineText(s.UpdatedLocalText, 9.8, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
                SetColumn(updTxt, 1);
                subRow.Children.Add(updTxt);
                col.Children.Add(subRow);

                item.Child = col;
                _streamListStack.Children.Add(item);
            }
        }

        private void RenderFilteredTailLines()
        {
            string q = (_lineFilterBox != null ? _lineFilterBox.Text : "") ?? "";
            q = q.Trim();

            StringBuilder sb = new StringBuilder();
            int shown = 0;
            for (int i = 0; i < _rawTailLines.Count; i++)
            {
                string line = _rawTailLines[i] ?? "";
                if (!string.IsNullOrEmpty(q) && line.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0)
                {
                    continue;
                }
                sb.AppendLine(line);
                shown++;
            }
            _logViewerBox.Text = sb.Length > 0
                ? sb.ToString().TrimEnd()
                : "(No matching log lines)";
        }
    }
}
