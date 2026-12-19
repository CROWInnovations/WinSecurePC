using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shell;
using System.Windows.Threading;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    /// <summary>
    /// Dedicated VirusTotal Online Binary Analysis & Multi-Engine Results Window.
    /// Automatically hashes the binary, queries VirusTotal v3 API (auto-uploading unseen binaries and polling results),
    /// and provides 1-click VirusTotal Web Report / Web Upload access.
    /// </summary>
    public sealed class VirusTotalWindow : Window
    {
        private readonly string _filePath;
        private readonly bool _showcaseMode;
        private Border _outerBorder;

        private TextBlock _valBinaryTitle;
        private TextBlock _valPath;
        private TextBlock _valSha256;
        private TextBlock _valSha1Md5;
        private Border _verdictBanner;
        private TextBlock _verdictHeadline;
        private TextBlock _verdictSubline;
        private PasswordBox _apiKeyBox;
        private DataGrid _enginesGrid;

        private VirusTotalReport _currentReport;
        private DispatcherTimer _pollTimer;
        private bool _wasPollingBeforePark;
        private bool _isParkedWhileLocked;
        private volatile bool _closed;

        public VirusTotalWindow(Window owner, string filePath, VirusTotalReport preloadedShowcase)
        {
            Owner = owner;
            _filePath = filePath ?? "";
            _showcaseMode = (preloadedShowcase != null);

            Title = "WinSecurePC — VirusTotal Binary Analysis Results";
            Width = 860;
            Height = 610;
            MinWidth = 680;
            MinHeight = 460;
            WindowStartupLocation = owner != null && owner.IsVisible
                ? WindowStartupLocation.CenterOwner
                : WindowStartupLocation.CenterScreen;
            WindowStyle = WindowStyle.None;
            Background = WidgetTheme.BrushWindowBg;
            Topmost = owner != null && owner.Topmost;

            WindowChrome.SetWindowChrome(this, new WindowChrome
            {
                CaptionHeight = 0,
                CornerRadius = new CornerRadius(10),
                GlassFrameThickness = new Thickness(0),
                ResizeBorderThickness = new Thickness(6),
                UseAeroCaptionButtons = false
            });

            BuildUi();

            _pollTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(4.5) };
            _pollTimer.Tick += delegate { PollPendingAnalysisAsync(); };

            Closed += delegate
            {
                _closed = true;
                if (_pollTimer != null) _pollTimer.Stop();
            };

            if (preloadedShowcase != null)
            {
                ApplyReportToUi(preloadedShowcase);
            }
            else
            {
                Loaded += delegate
                {
                    try { Activate(); Focus(); } catch { }
                    StartOnlineAnalysisAsync(true);
                };
            }
        }

        private void BuildUi()
        {
            _outerBorder = new Border
            {
                Background = WidgetTheme.BrushWindowBg,
                BorderBrush = WidgetTheme.BrushRoyalPurpleOutline,
                BorderThickness = new Thickness(2.0),
                CornerRadius = new CornerRadius(10)
            };

            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 0: Header
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 1: Binary Digests Card
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 2: Verdict Banner
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 3: API Key / Upload Bar
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // 4: Engine Verdicts Grid
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 5: Footer Actions

            // Row 0: Header
            Border hdr = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, 0, 1),
                CornerRadius = new CornerRadius(10, 10, 0, 0),
                Padding = new Thickness(14, 9, 12, 9)
            };
            hdr.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (e.LeftButton == MouseButtonState.Pressed) { try { DragMove(); } catch { } }
            };

            Grid hg = new Grid();
            hg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            UIElement shield = TrayShieldIconRenderer.CreateVectorShieldGraphic(22, WidgetTheme.BrushCyan);
            Grid.SetColumn(shield, 0);
            hg.Children.Add(shield);

            TextBlock titleTxt = WidgetTheme.MakeSingleLineText(
                "  VIRUSTOTAL ONLINE BINARY ANALYSIS & MULTI-ENGINE VERDICTS",
                12.2, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            Grid.SetColumn(titleTxt, 1);
            hg.Children.Add(titleTxt);

            Button closeBtn = WidgetTheme.MakeTacticalButton("X", WidgetTheme.BrushCrimson, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(9, 2, 9, 2));
            closeBtn.Click += delegate { Close(); };
            Grid.SetColumn(closeBtn, 2);
            hg.Children.Add(closeBtn);
            hdr.Child = hg;
            Grid.SetRow(hdr, 0);
            root.Children.Add(hdr);

            // Row 1: Binary Identity & Cryptographic Hashes Card
            Border binCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 9, 12, 9),
                Margin = new Thickness(12, 10, 12, 8)
            };
            StackPanel binStack = new StackPanel();
            _valBinaryTitle = WidgetTheme.MakeSingleLineText("Computing SHA-256, SHA-1 & MD5 digests...", 12.6, FontWeights.Bold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontMono);
            _valBinaryTitle.Margin = new Thickness(0, 0, 0, 4);
            binStack.Children.Add(_valBinaryTitle);

            _valPath = AddHashLine(binStack, "Executable:", _filePath, WidgetTheme.BrushTextSecondary);
            _valSha256 = AddHashLine(binStack, "SHA-256:", "—", WidgetTheme.BrushCyan);
            _valSha1Md5 = AddHashLine(binStack, "SHA-1 / MD5:", "—", WidgetTheme.BrushTextMuted);

            binCard.Child = binStack;
            Grid.SetRow(binCard, 1);
            root.Children.Add(binCard);

            // Row 2: Verdict Banner
            _verdictBanner = new Border
            {
                Background = WidgetTheme.BrushCyanDim,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(3, 1, 1, 1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 8, 12, 8),
                Margin = new Thickness(12, 0, 12, 8)
            };
            StackPanel vStack = new StackPanel();
            _verdictHeadline = WidgetTheme.MakeSingleLineText("Contacting VirusTotal...", 12.8, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            _verdictSubline = WidgetTheme.MakeSingleLineText("Checking SHA-256 reputation & multi-engine sandbox verdicts...", 11.2, FontWeights.Normal, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi);
            _verdictSubline.Margin = new Thickness(0, 2, 0, 0);
            vStack.Children.Add(_verdictHeadline);
            vStack.Children.Add(_verdictSubline);
            _verdictBanner.Child = vStack;
            Grid.SetRow(_verdictBanner, 2);
            root.Children.Add(_verdictBanner);

            // Row 3: VirusTotal API Key & Direct Upload Controls
            Border apiBar = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(12, 0, 12, 8)
            };
            Grid apiGrid = new Grid();
            apiGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            apiGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            apiGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            apiGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock apiLbl = WidgetTheme.MakeSingleLineText("VirusTotal API Key (optional for auto-upload & table):", 10.8, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            apiLbl.Margin = new Thickness(0, 0, 8, 0);
            Grid.SetColumn(apiLbl, 0);
            apiGrid.Children.Add(apiLbl);

            _apiKeyBox = new PasswordBox
            {
                Password = _showcaseMode ? "" : VirusTotalClient.LoadConfiguredApiKey(),
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(7, 3, 7, 3),
                Margin = new Thickness(0, 0, 8, 0),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.5
            };
            WidgetTheme.HardenPasswordInput(_apiKeyBox, 128);
            Grid.SetColumn(_apiKeyBox, 1);
            apiGrid.Children.Add(_apiKeyBox);

            Button queryBtn = WidgetTheme.MakeTacticalButton("Save Key & Query VT", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 4, 10, 4));
            queryBtn.Margin = new Thickness(0, 0, 6, 0);
            queryBtn.Click += delegate
            {
                string k = (_apiKeyBox.Password ?? "").Trim();
                if (!string.IsNullOrEmpty(k)) VirusTotalClient.SaveApiKey(k);
                StartOnlineAnalysisAsync(true);
            };
            Grid.SetColumn(queryBtn, 2);
            apiGrid.Children.Add(queryBtn);

            StackPanel vtRightBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Button forceUploadBtn = WidgetTheme.MakeTacticalButton("Upload Binary Now", WidgetTheme.BrushAmber, WidgetTheme.BrushAmberDim, WidgetTheme.BrushAmber, new Thickness(10, 4, 10, 4));
            forceUploadBtn.Margin = new Thickness(0, 0, 6, 0);
            forceUploadBtn.Click += delegate { ForceUploadBinaryAsync(); };
            vtRightBtns.Children.Add(forceUploadBtn);

            Button editVtColsBtn = WidgetTheme.MakeEditColumnsButton(
                delegate { return _enginesGrid; },
                null,
                new Thickness(8, 3.5, 8, 3.5));
            vtRightBtns.Children.Add(editVtColsBtn);

            Grid.SetColumn(vtRightBtns, 3);
            apiGrid.Children.Add(vtRightBtns);

            apiBar.Child = apiGrid;
            Grid.SetRow(apiBar, 3);
            root.Children.Add(apiBar);

            // Row 4: Security Vendor Engine Results DataGrid (Zero Empty Columns)
            _enginesGrid = new DataGrid { Margin = new Thickness(12, 0, 12, 8) };
            WidgetTheme.StyleDarkDataGrid(_enginesGrid);
            _enginesGrid.Columns.Add(WidgetTheme.MakeAutoCol("Security Vendor", "EngineName", false, 145, 230));
            _enginesGrid.Columns.Add(WidgetTheme.MakeAutoCol("Category", "Category", true, 105, 145));
            _enginesGrid.Columns.Add(WidgetTheme.MakeAutoCol("Engine Version", "EngineVersion", true, 110, 165));
            _enginesGrid.Columns.Add(WidgetTheme.MakeAutoCol("Signature Date", "EngineUpdate", true, 105, 145));
            _enginesGrid.Columns.Add(WidgetTheme.MakeStarCol("Detection / Result", "Result", true, 180));
            WidgetTheme.RegisterTableColumnManager(_enginesGrid, "vt.vendor_engines");
            Grid.SetRow(_enginesGrid, 4);
            root.Children.Add(_enginesGrid);

            // Row 5: Footer Web & Copy Buttons
            Border footer = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 1, 0, 0),
                CornerRadius = new CornerRadius(0, 0, 10, 10),
                Padding = new Thickness(12, 8, 12, 8)
            };
            Grid fg = new Grid();
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            Button openWebRepBtn = WidgetTheme.MakeTacticalButton("Open VirusTotal Web Report ↗", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(11, 4, 11, 4));
            openWebRepBtn.Margin = new Thickness(0, 0, 8, 0);
            openWebRepBtn.Click += delegate
            {
                if (_currentReport != null && !string.IsNullOrEmpty(_currentReport.GuiReportUrl))
                {
                    OpenUrl(_currentReport.GuiReportUrl);
                }
            };
            Grid.SetColumn(openWebRepBtn, 0);
            fg.Children.Add(openWebRepBtn);

            Button openWebUpBtn = WidgetTheme.MakeTacticalButton("Open VirusTotal Web Upload ↗", WidgetTheme.BrushAmber, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(11, 4, 11, 4));
            openWebUpBtn.Margin = new Thickness(0, 0, 8, 0);
            openWebUpBtn.ToolTip = "Copies binary file path to clipboard and opens virustotal.com/gui/home/upload";
            openWebUpBtn.Click += delegate
            {
                if (!string.IsNullOrEmpty(_filePath)) { try { Clipboard.SetText(_filePath); } catch { } }
                OpenUrl("https://www.virustotal.com/gui/home/upload");
            };
            Grid.SetColumn(openWebUpBtn, 1);
            fg.Children.Add(openWebUpBtn);

            Button copyHashBtn = WidgetTheme.MakeTacticalButton("Copy SHA-256", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(11, 4, 11, 4));
            copyHashBtn.Click += delegate
            {
                if (_currentReport != null && !string.IsNullOrEmpty(_currentReport.Sha256))
                {
                    Clipboard.SetText(_currentReport.Sha256);
                }
            };
            Grid.SetColumn(copyHashBtn, 2);
            fg.Children.Add(copyHashBtn);

            Button doneBtn = WidgetTheme.MakeTacticalButton("Close", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(14, 4, 14, 4));
            doneBtn.Click += delegate { Close(); };
            Grid.SetColumn(doneBtn, 4);
            fg.Children.Add(doneBtn);

            footer.Child = fg;
            Grid.SetRow(footer, 5);
            root.Children.Add(footer);

            _outerBorder.Child = root;
            Content = _outerBorder;
            Icon = TrayShieldIconRenderer.CreateWindowTaskbarIconSource(ShieldVisualState.Enforcing);
            WidgetTheme.ApplyAppFontSizeToSubtree(_outerBorder, UserDisplaySettings.Current.AppFontSize);
        }

        private static TextBlock AddHashLine(StackPanel parent, string label, string val, Brush fg)
        {
            Grid g = new Grid { Margin = new Thickness(0, 2, 0, 2) };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(95) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            TextBlock l = WidgetTheme.MakeSingleLineText(label, 10.6, FontWeights.SemiBold, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            TextBlock v = WidgetTheme.MakeSingleLineText(val, 11.1, FontWeights.SemiBold, fg, WidgetTheme.FontMono);
            Grid.SetColumn(l, 0);
            Grid.SetColumn(v, 1);
            g.Children.Add(l);
            g.Children.Add(v);
            parent.Children.Add(g);
            return v;
        }

        private void StartOnlineAnalysisAsync(bool autoUploadIf404)
        {
            string key = (_apiKeyBox.Password ?? "").Trim();
            _verdictHeadline.Text = "Analyzing Binary on VirusTotal...";
            _verdictSubline.Text = "Computing cryptographic hashes & checking VirusTotal status...";

            ThreadPool.QueueUserWorkItem(delegate
            {
                VirusTotalReport rep = VirusTotalClient.QueryOrUploadBinary(_filePath, key, autoUploadIf404);
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_closed) return;
                    ApplyReportToUi(rep);
                    if (rep != null && rep.AnalysisPending && !string.IsNullOrEmpty(rep.AnalysisId))
                    {
                        if (_isParkedWhileLocked) _wasPollingBeforePark = true;
                        else _pollTimer.Start();
                    }
                }));
            });
        }

        private void ForceUploadBinaryAsync()
        {
            string key = (_apiKeyBox.Password ?? "").Trim();
            if (!string.IsNullOrEmpty(key)) VirusTotalClient.SaveApiKey(key);

            if (string.IsNullOrEmpty(key) && string.IsNullOrEmpty(VirusTotalClient.LoadConfiguredApiKey()))
            {
                if (!string.IsNullOrEmpty(_filePath)) { try { Clipboard.SetText(_filePath); } catch { } }
                _verdictHeadline.Text = "VIRUSTOTAL API KEY REQUIRED FOR IN-WINDOW UPLOAD";
                _verdictSubline.Text = "Binary path copied to clipboard — enter a VirusTotal API key above for direct upload, or click 'Open VirusTotal Web Upload ↗' below.";
                return;
            }

            _verdictHeadline.Text = "Uploading Binary Bytes to VirusTotal...";
            _verdictSubline.Text = "Submitting multipart binary to https://www.virustotal.com/api/v3/files ...";

            ThreadPool.QueueUserWorkItem(delegate
            {
                VirusTotalReport rep = VirusTotalClient.UploadBinaryToVirusTotal(_filePath, key, _currentReport);
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_closed) return;
                    ApplyReportToUi(rep);
                    if (rep != null && rep.AnalysisPending && !string.IsNullOrEmpty(rep.AnalysisId))
                    {
                        if (_isParkedWhileLocked) _wasPollingBeforePark = true;
                        else _pollTimer.Start();
                    }
                }));
            });
        }

        private void PollPendingAnalysisAsync()
        {
            if (_currentReport == null || !_currentReport.AnalysisPending || string.IsNullOrEmpty(_currentReport.AnalysisId))
            {
                _pollTimer.Stop();
                return;
            }

            string analysisId = _currentReport.AnalysisId;
            string key = (_apiKeyBox.Password ?? "").Trim();

            ThreadPool.QueueUserWorkItem(delegate
            {
                VirusTotalReport updated = VirusTotalClient.PollAnalysis(analysisId, _currentReport, key);
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_closed) return;
                    ApplyReportToUi(updated);
                    if (updated == null || !updated.AnalysisPending)
                    {
                        _pollTimer.Stop();
                    }
                }));
            });
        }

        private void ApplyReportToUi(VirusTotalReport rep)
        {
            if (rep == null) return;
            _currentReport = rep;

            double mb = rep.FileSizeBytes / (1024.0 * 1024.0);
            string sizeLbl = mb >= 1.0
                ? (mb.ToString("0.00") + " MB")
                : ((rep.FileSizeBytes / 1024.0).ToString("0.0") + " KB");

            _valBinaryTitle.Text = string.Format("{0}   ·   {1}   ·   {2}   ·   {3}",
                rep.FileName ?? "Unknown",
                sizeLbl,
                rep.SignatureSummary ?? "—",
                rep.FileVersion ?? "—");

            _valPath.Text = rep.FilePath ?? "—";
            _valSha256.Text = rep.Sha256 ?? "—";
            _valSha1Md5.Text = string.Format("SHA-1: {0}   |   MD5: {1}", rep.Sha1 ?? "—", rep.Md5 ?? "—");

            int flagged = rep.MaliciousCount + rep.SuspiciousCount;
            if (rep.TotalEngines > 0 && flagged == 0)
            {
                _verdictBanner.Background = WidgetTheme.BrushEmeraldDim;
                _verdictBanner.BorderBrush = WidgetTheme.BrushEmerald;
                _verdictHeadline.Foreground = WidgetTheme.BrushEmerald;
                _verdictHeadline.Text = string.Format("VIRUSTOTAL VERDICT: CLEAN  (0 / {0} Security Vendors Flagged)  ·  Reputation: {1}",
                    rep.TotalEngines, rep.Reputation);
                _verdictSubline.Text = string.Format("Last Analyzed: {0}   |   {1} harmless · {2} undetected",
                    rep.LastAnalysisLocal ?? "Recent", rep.HarmlessCount, rep.UndetectedCount);
            }
            else if (flagged > 0)
            {
                _verdictBanner.Background = WidgetTheme.BrushCrimsonDim;
                _verdictBanner.BorderBrush = WidgetTheme.BrushCrimson;
                _verdictHeadline.Foreground = WidgetTheme.BrushCrimson;
                _verdictHeadline.Text = string.Format("VIRUSTOTAL ALERT: {0} / {1} VENDORS FLAGGED  ({2})",
                    flagged, rep.TotalEngines, !string.IsNullOrEmpty(rep.ThreatLabel) ? rep.ThreatLabel : "Malicious / Suspicious");
                _verdictSubline.Text = rep.StatusMessage ?? "";
            }
            else
            {
                _verdictBanner.Background = WidgetTheme.BrushCyanDim;
                _verdictBanner.BorderBrush = WidgetTheme.BrushCyan;
                _verdictHeadline.Foreground = WidgetTheme.BrushCyan;
                _verdictHeadline.Text = rep.AnalysisPending
                    ? "VIRUSTOTAL UPLOADED — MULTI-ENGINE ANALYSIS IN PROGRESS..."
                    : "VIRUSTOTAL READY — SHA-256 VERIFIED";
                _verdictSubline.Text = rep.StatusMessage ?? "";
            }

            _enginesGrid.ItemsSource = null;
            _enginesGrid.ItemsSource = rep.Engines ?? new List<VirusTotalEngineRow>();
        }

        private static void OpenUrl(string url)
        {
            try
            {
                if (!InputSecurityGuard.IsSafeHttpsUrl(url, new string[] { "virustotal.com" })) return;
                Process.Start(new ProcessStartInfo { FileName = url.Trim(), UseShellExecute = true });
            }
            catch { }
        }

        public void SaveRenderedPng(string filePath)
        {
            UpdateLayout();
            int pxW = (int)Math.Max(480, Math.Round(ActualWidth));
            int pxH = (int)Math.Max(320, Math.Round(ActualHeight));
            RenderTargetBitmap rtb = new RenderTargetBitmap(pxW, pxH, 96, 96, PixelFormats.Pbgra32);
            rtb.Render(_outerBorder);
            PngBitmapEncoder enc = new PngBitmapEncoder();
            enc.Frames.Add(BitmapFrame.Create(rtb));
            string dir = Path.GetDirectoryName(filePath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
            using (FileStream fs = new FileStream(filePath, FileMode.Create, FileAccess.Write))
            {
                enc.Save(fs);
            }
        }

        public void SetParkedWhileConsoleLocked(bool parked)
        {
            _isParkedWhileLocked = parked;
            if (parked)
            {
                _wasPollingBeforePark = _wasPollingBeforePark || (_pollTimer != null && _pollTimer.IsEnabled);
                if (_pollTimer != null) _pollTimer.Stop();
            }
            else if (!_closed && IsLoaded && _wasPollingBeforePark)
            {
                _wasPollingBeforePark = false;
                if (_pollTimer != null && !_pollTimer.IsEnabled) _pollTimer.Start();
            }
        }
    }
}
