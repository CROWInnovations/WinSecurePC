using System;
using System.Collections.Generic;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shell;
using System.Windows.Threading;
using Forms = System.Windows.Forms;

namespace WinSecurePC.Widget
{
    /// <summary>
    /// Dedicated modeless resizable pop-out Flow Map window (SecurePC v2.4 Issue #1.1.E parity).
    /// Keeps Owner = null so minimizing MainWidgetWindow to the compact banner or hiding to the
    /// system tray never hides open SOC secondary-monitor map windows. All open instances are
    /// tracked and closed cleanly when WinSecurePC exits.
    /// </summary>
    public sealed class LiveMapPopoutWindow : Window
    {
        private static readonly List<LiveMapPopoutWindow> OpenWindows = new List<LiveMapPopoutWindow>();

        private readonly Action<bool> _onRefreshRequested;
        private readonly Func<KeyEventArgs, bool> _shortcutKeyHandler;
        private readonly DispatcherTimer _refreshTimer;
        private readonly DispatcherTimer _pulseTimer;

        private Border _outerBorder;
        private Grid _bodyOverlayHost;
        private Border _liveBadgeDot;
        private TextBlock _syncStampText;
        private TextBlock _headerTitleText;
        private Button _fullscreenBtn;
        private bool _pulseDimPhase;
        private bool _isFullscreen;
        private bool _restoreFullscreenOnUnminimize;
        private readonly bool _startFullscreen;
        private Rect _restoreBounds = new Rect(90, 60, 1280, 780);

        // Built-in Full Screen Node Inspection Modal Overlay
        private Grid _modalOverlay;
        private Border _modalCard;
        private Border _modalHeaderBorder;
        private TextBlock _modalCalloutText;
        private TextBlock _modalTitleText;
        private TextBlock _modalSubtitleText;
        private TextBox _modalBodyBox;
        private Button _modalPrimaryActionBtn;
        private Action _modalPrimaryAction;
        private string _modalCopyPayload;

        public bool IsFullscreen
        {
            get { return _isFullscreen; }
        }

        public Rect SavedRestoreBoundsForPark
        {
            get { return _restoreBounds; }
        }

        public void SetParkedWhileConsoleLocked(bool parked)
        {
            if (parked)
            {
                if (_refreshTimer != null) _refreshTimer.Stop();
                if (_pulseTimer != null) _pulseTimer.Stop();
            }
            else if (IsLoaded)
            {
                if (_refreshTimer != null && !_refreshTimer.IsEnabled) _refreshTimer.Start();
                if (_pulseTimer != null && !_pulseTimer.IsEnabled) _pulseTimer.Start();
            }
        }

        public void RestoreExactBoundsAfterUnpark(
            double left,
            double top,
            double width,
            double height,
            bool wasFullscreen,
            Rect savedRestoreBounds)
        {
            _restoreFullscreenOnUnminimize = false;
            WindowStartupLocation = WindowStartupLocation.Manual;
            if (savedRestoreBounds.Width >= MinWidth && savedRestoreBounds.Height >= MinHeight)
            {
                _restoreBounds = savedRestoreBounds;
            }
            _isFullscreen = wasFullscreen;
            WindowState = WindowState.Normal;
            ResizeMode = wasFullscreen ? ResizeMode.NoResize : ResizeMode.CanResizeWithGrip;
            if (_outerBorder != null)
            {
                _outerBorder.BorderThickness = new Thickness(wasFullscreen ? 1.0 : 2.2);
            }
            Left = left;
            Top = top;
            Width = Math.Max(MinWidth, width);
            Height = Math.Max(MinHeight, height);
            UpdateFullscreenButtonVisual();
        }

        public static int OpenCount
        {
            get { return OpenWindows.Count; }
        }

        public static LiveMapPopoutWindow LatestOpenWindow
        {
            get
            {
                if (OpenWindows.Count == 0) return null;
                return OpenWindows[OpenWindows.Count - 1];
            }
        }

        public static void CloseAllOpenWindows()
        {
            LiveMapPopoutWindow[] copy = OpenWindows.ToArray();
            OpenWindows.Clear();
            for (int i = 0; i < copy.Length; i++)
            {
                try
                {
                    if (copy[i] != null)
                    {
                        copy[i].Close();
                    }
                }
                catch
                {
                }
            }
        }

        public LiveMapPopoutWindow(
            string baseDir,
            string mapTitle,
            FrameworkElement headerCenterControls,
            FrameworkElement mapBodyContent,
            Action onLiveRefreshTick,
            Func<KeyEventArgs, bool> shortcutKeyHandler)
            : this(
                baseDir,
                mapTitle,
                headerCenterControls,
                mapBodyContent,
                delegate(bool manual) { if (onLiveRefreshTick != null) onLiveRefreshTick(); },
                shortcutKeyHandler,
                true)
        {
        }

        public LiveMapPopoutWindow(
            string baseDir,
            string mapTitle,
            FrameworkElement headerCenterControls,
            FrameworkElement mapBodyContent,
            Action<bool> onRefreshRequested,
            Func<KeyEventArgs, bool> shortcutKeyHandler,
            bool startFullscreen)
        {
            _onRefreshRequested = onRefreshRequested;
            _shortcutKeyHandler = shortcutKeyHandler;
            _startFullscreen = startFullscreen;

            Title = "WinSecurePC — " + (string.IsNullOrEmpty(mapTitle) ? "Live Flow Map" : mapTitle);
            Owner = null;
            ShowInTaskbar = true;
            WindowStyle = WindowStyle.None;
            AllowsTransparency = false;
            ResizeMode = ResizeMode.CanResizeWithGrip;
            Background = WidgetTheme.BrushWindowBg;
            Width = 1280;
            Height = 780;
            MinWidth = 760;
            MinHeight = 480;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;

            WindowChrome chrome = new WindowChrome
            {
                CaptionHeight = 0,
                CornerRadius = new CornerRadius(0),
                GlassFrameThickness = new Thickness(0),
                ResizeBorderThickness = new Thickness(6),
                UseAeroCaptionButtons = false
            };
            WindowChrome.SetWindowChrome(this, chrome);

            if (!string.IsNullOrEmpty(baseDir))
            {
                try
                {
                    string icoPath = Path.Combine(baseDir, "assets", "winsecurepc.ico");
                    if (File.Exists(icoPath))
                    {
                        BitmapImage bi = new BitmapImage();
                        bi.BeginInit();
                        bi.CacheOption = BitmapCacheOption.OnLoad;
                        bi.UriSource = new Uri(icoPath, UriKind.Absolute);
                        bi.EndInit();
                        bi.Freeze();
                        Icon = bi;
                    }
                }
                catch
                {
                }
            }

            BuildLayout(mapTitle, headerCenterControls, mapBodyContent);

            _refreshTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher);
            _refreshTimer.Interval = TimeSpan.FromSeconds(5.0);
            _refreshTimer.Tick += delegate
            {
                // Never interrupt an active card drag, resize thumb drag, or rubber-band marquee selection!
                if (IsMouseCaptureWithin || (_modalOverlay != null && _modalOverlay.Visibility == Visibility.Visible))
                {
                    return;
                }
                TriggerSync(false);
            };

            _pulseTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher);
            _pulseTimer.Interval = TimeSpan.FromMilliseconds(520);
            _pulseTimer.Tick += delegate
            {
                _pulseDimPhase = !_pulseDimPhase;
                if (_liveBadgeDot != null)
                {
                    _liveBadgeDot.Opacity = _pulseDimPhase ? 0.36 : 1.0;
                }
            };

            SourceInitialized += delegate
            {
                if (_startFullscreen && !_isFullscreen)
                {
                    EnterFullscreenBounds();
                }
            };

            Loaded += delegate
            {
                if (!OpenWindows.Contains(this))
                {
                    OpenWindows.Add(this);
                }
                UpdateSyncTimestamp();
                _refreshTimer.Start();
                _pulseTimer.Start();
            };

            Closed += delegate
            {
                _refreshTimer.Stop();
                _pulseTimer.Stop();
                OpenWindows.Remove(this);
            };

            StateChanged += delegate
            {
                if (WindowState == WindowState.Normal && _restoreFullscreenOnUnminimize)
                {
                    _restoreFullscreenOnUnminimize = false;
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (IsLoaded && WindowState == WindowState.Normal)
                        {
                            EnterFullscreenBounds();
                        }
                    }), DispatcherPriority.Loaded);
                }
            };

            PreviewKeyDown += OnPreviewKeyDown;
        }

        private void BuildLayout(string mapTitle, FrameworkElement headerCenterControls, FrameworkElement mapBodyContent)
        {
            _outerBorder = new Border
            {
                Background = WidgetTheme.BrushWindowBg,
                BorderBrush = WidgetTheme.BrushRoyalPurpleOutline,
                BorderThickness = new Thickness(2.2)
            };

            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Border headerBar = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(10, 6, 10, 6)
            };
            headerBar.MouseLeftButtonDown += OnHeaderMouseLeftButtonDown;

            Grid hdrGrid = new Grid();
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            // Left: Pulsing LIVE UPDATING badge + Map Title + Sync Stamp
            StackPanel leftStack = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };

            Border livePill = new Border
            {
                Background = WidgetTheme.BrushEmeraldDim,
                BorderBrush = WidgetTheme.BrushEmerald,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(7, 2, 8, 2),
                Margin = new Thickness(0, 0, 9, 0),
                VerticalAlignment = VerticalAlignment.Center
            };

            StackPanel liveInner = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };

            _liveBadgeDot = new Border
            {
                Width = 7,
                Height = 7,
                CornerRadius = new CornerRadius(3.5),
                Background = WidgetTheme.BrushEmerald,
                Margin = new Thickness(0, 0, 5, 0),
                VerticalAlignment = VerticalAlignment.Center
            };
            liveInner.Children.Add(_liveBadgeDot);
            liveInner.Children.Add(WidgetTheme.MakeSingleLineText(
                "LIVE UPDATING", 10.2, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono));
            livePill.Child = liveInner;
            leftStack.Children.Add(livePill);

            _headerTitleText = WidgetTheme.MakeSingleLineText(
                string.IsNullOrEmpty(mapTitle) ? "Live Flow Map" : mapTitle,
                13.0,
                FontWeights.Bold,
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.FontUi);
            _headerTitleText.Margin = new Thickness(0, 0, 10, 0);
            leftStack.Children.Add(_headerTitleText);

            _syncStampText = WidgetTheme.MakeSingleLineText(
                "Synced " + DateTime.Now.ToString("HH:mm:ss"),
                10.5,
                FontWeights.Normal,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontMono);
            leftStack.Children.Add(_syncStampText);

            Grid.SetColumn(leftStack, 0);
            hdrGrid.Children.Add(leftStack);

            // Center: Optional time-window / viewpoint / camera toolbar controls
            Border centerSlot = new Border
            {
                Padding = new Thickness(8, 0, 8, 0),
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Right
            };
            if (headerCenterControls != null)
            {
                centerSlot.Child = headerCenterControls;
            }
            Grid.SetColumn(centerSlot, 1);
            hdrGrid.Children.Add(centerSlot);

            // Right: Sync, Fullscreen, Close
            StackPanel rightActions = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };

            Button screenshotPopBtn = WidgetTheme.MakeForensicScreenshotButton(
                delegate { return _bodyOverlayHost; },
                delegate { return this; },
                delegate { return _headerTitleText != null ? _headerTitleText.Text : "FullScreenMap"; },
                delegate(string msg)
                {
                    if (_syncStampText != null && !string.IsNullOrEmpty(msg))
                    {
                        _syncStampText.Text = msg.IndexOf("->", StringComparison.Ordinal) >= 0
                            ? "✓ PNG Saved (" + DateTime.Now.ToString("HH:mm:ss") + ")"
                            : msg;
                        _syncStampText.Foreground = WidgetTheme.BrushEmerald;
                        _syncStampText.ToolTip = msg;
                    }
                },
                new Thickness(8, 3, 8, 3));
            screenshotPopBtn.Margin = new Thickness(0, 0, 5, 0);
            rightActions.Children.Add(screenshotPopBtn);

            Button syncBtn = WidgetTheme.MakeTacticalButton(
                "↻ Sync",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(8, 3, 8, 3));
            syncBtn.Margin = new Thickness(0, 0, 5, 0);
            syncBtn.ToolTip = "Force immediate telemetry & topology sync now";
            syncBtn.Click += delegate
            {
                TriggerSyncNow();
            };
            rightActions.Children.Add(syncBtn);

            _fullscreenBtn = WidgetTheme.MakeTacticalButton(
                "⛶ Fullscreen",
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.BrushCardAltBg,
                WidgetTheme.BrushBorder,
                new Thickness(8, 3, 8, 3));
            _fullscreenBtn.Margin = new Thickness(0, 0, 5, 0);
            _fullscreenBtn.ToolTip = "Toggle borderless monitor fullscreen (F11)";
            _fullscreenBtn.Click += delegate
            {
                ToggleFullscreen();
            };
            rightActions.Children.Add(_fullscreenBtn);

            Button closeBtn = WidgetTheme.MakeTacticalButton(
                "✕ Close",
                WidgetTheme.BrushCrimsonBright,
                WidgetTheme.BrushCrimsonDim,
                WidgetTheme.BrushCrimson,
                new Thickness(8, 3, 8, 3));
            closeBtn.ToolTip = "Close this pop-out Flow Map window";
            closeBtn.Click += delegate
            {
                Close();
            };
            rightActions.Children.Add(closeBtn);

            Grid.SetColumn(rightActions, 2);
            hdrGrid.Children.Add(rightActions);

            headerBar.Child = hdrGrid;
            Grid.SetRow(headerBar, 0);
            root.Children.Add(headerBar);

            Border bodyHost = new Border
            {
                Padding = new Thickness(8),
                Background = WidgetTheme.BrushWindowBg
            };
            _bodyOverlayHost = new Grid();
            if (mapBodyContent != null)
            {
                _bodyOverlayHost.Children.Add(mapBodyContent);
            }
            BuildNodeInspectionModalOverlay();
            _bodyOverlayHost.Children.Add(_modalOverlay);
            bodyHost.Child = _bodyOverlayHost;
            Grid.SetRow(bodyHost, 1);
            root.Children.Add(bodyHost);

            _outerBorder.Child = root;
            Content = _outerBorder;
            Icon = TrayShieldIconRenderer.CreateWindowTaskbarIconSource(ShieldVisualState.Enforcing);
            WidgetTheme.ApplyAppFontSizeToSubtree(_outerBorder, WinSecurePC.Core.UserDisplaySettings.Current.AppFontSize);
        }

        public void SetHeaderTitle(string mapTitle)
        {
            if (!string.IsNullOrEmpty(mapTitle))
            {
                Title = "WinSecurePC — " + mapTitle;
                if (_headerTitleText != null) _headerTitleText.Text = mapTitle;
            }
        }

        private void BuildNodeInspectionModalOverlay()
        {
            _modalOverlay = new Grid
            {
                Background = new SolidColorBrush(Color.FromArgb(176, 4, 8, 18)),
                Visibility = Visibility.Collapsed
            };
            Panel.SetZIndex(_modalOverlay, 4000);

            _modalOverlay.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (_modalCard != null && !_modalCard.IsMouseOver)
                {
                    e.Handled = true;
                    CloseNodeInspectionModal();
                }
            };

            _modalCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(2.0),
                CornerRadius = new CornerRadius(10),
                MinWidth = 520,
                MaxWidth = 880,
                MaxHeight = 560,
                Margin = new Thickness(28, 20, 28, 20),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                ClipToBounds = true
            };
            _modalCard.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e) { e.Handled = true; };

            Grid cardLayout = new Grid();
            cardLayout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            cardLayout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            _modalHeaderBorder = new Border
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
            _modalCalloutText = WidgetTheme.MakeSingleLineText("FLOW NODE DOSSIER", 10.0, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            _modalTitleText = new TextBlock
            {
                Text = "—",
                FontFamily = WidgetTheme.FontMono,
                FontSize = 14.5,
                FontWeight = FontWeights.Bold,
                Foreground = WidgetTheme.BrushSoftWhite,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 2, 0, 2)
            };
            _modalSubtitleText = new TextBlock
            {
                Text = "",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.6,
                FontWeight = FontWeights.SemiBold,
                Foreground = WidgetTheme.BrushTextSecondary,
                TextWrapping = TextWrapping.Wrap
            };
            titleCol.Children.Add(_modalCalloutText);
            titleCol.Children.Add(_modalTitleText);
            titleCol.Children.Add(_modalSubtitleText);
            Grid.SetColumn(titleCol, 0);
            hdrGrid.Children.Add(titleCol);

            StackPanel btnBar = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Top };

            _modalPrimaryActionBtn = WidgetTheme.MakeTacticalButton("Analyze Process & Binary", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 4, 10, 4));
            _modalPrimaryActionBtn.Margin = new Thickness(0, 0, 6, 0);
            _modalPrimaryActionBtn.Visibility = Visibility.Collapsed;
            _modalPrimaryActionBtn.Click += delegate
            {
                Action act = _modalPrimaryAction;
                CloseNodeInspectionModal();
                if (act != null) act();
            };
            btnBar.Children.Add(_modalPrimaryActionBtn);

            Button copyBtn = WidgetTheme.MakeTacticalButton("Copy", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(11, 4, 11, 4));
            copyBtn.Margin = new Thickness(0, 0, 6, 0);
            copyBtn.Click += delegate
            {
                if (!string.IsNullOrEmpty(_modalCopyPayload))
                {
                    try { Clipboard.SetText(_modalCopyPayload); } catch { }
                }
            };
            btnBar.Children.Add(copyBtn);

            Button closeXBtn = WidgetTheme.MakeTacticalButton("X", WidgetTheme.BrushCrimson, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushCrimson, new Thickness(10, 4, 10, 4));
            closeXBtn.Click += delegate { CloseNodeInspectionModal(); };
            btnBar.Children.Add(closeXBtn);

            Grid.SetColumn(btnBar, 1);
            hdrGrid.Children.Add(btnBar);
            _modalHeaderBorder.Child = hdrGrid;
            Grid.SetRow(_modalHeaderBorder, 0);
            cardLayout.Children.Add(_modalHeaderBorder);

            ScrollViewer bodyScroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                Padding = new Thickness(14, 12, 14, 14),
                Background = WidgetTheme.BrushInputBg
            };
            _modalBodyBox = new TextBox
            {
                IsReadOnly = true,
                BorderThickness = new Thickness(0),
                Background = Brushes.Transparent,
                Foreground = WidgetTheme.BrushTextPrimary,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.8,
                TextWrapping = TextWrapping.Wrap
            };
            bodyScroll.Content = _modalBodyBox;
            Grid.SetRow(bodyScroll, 1);
            cardLayout.Children.Add(bodyScroll);

            _modalCard.Child = cardLayout;
            _modalOverlay.Children.Add(_modalCard);
        }

        public void ShowNodeInspectionModal(
            string callout,
            string title,
            string subtitle,
            string bodyText,
            Brush headerBg,
            Brush accentBrush,
            Brush subBrush,
            Brush calloutBrush,
            string primaryActionLabel,
            Action onPrimaryAction)
        {
            if (_modalOverlay == null) return;
            _modalCard.BorderBrush = accentBrush ?? WidgetTheme.BrushCyan;
            _modalHeaderBorder.Background = headerBg ?? WidgetTheme.BrushHeaderBg;
            _modalHeaderBorder.BorderBrush = accentBrush ?? WidgetTheme.BrushCyan;
            _modalCalloutText.Text = string.IsNullOrEmpty(callout) ? "FLOW NODE DOSSIER" : callout;
            _modalCalloutText.Foreground = calloutBrush ?? WidgetTheme.BrushCyan;
            _modalTitleText.Text = title ?? "—";
            _modalSubtitleText.Text = subtitle ?? "";
            _modalSubtitleText.Foreground = subBrush ?? WidgetTheme.BrushTextSecondary;
            _modalBodyBox.Text = bodyText ?? "";
            _modalCopyPayload = (title ?? "") + "\n" + (bodyText ?? "");

            _modalPrimaryAction = onPrimaryAction;
            if (!string.IsNullOrEmpty(primaryActionLabel) && onPrimaryAction != null)
            {
                Button styled = WidgetTheme.MakeTacticalButton(primaryActionLabel, WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 4, 10, 4));
                _modalPrimaryActionBtn.Template = styled.Template;
                _modalPrimaryActionBtn.Visibility = Visibility.Visible;
            }
            else
            {
                _modalPrimaryActionBtn.Visibility = Visibility.Collapsed;
            }

            _modalOverlay.Visibility = Visibility.Visible;
        }

        public void CloseNodeInspectionModal()
        {
            if (_modalOverlay != null) _modalOverlay.Visibility = Visibility.Collapsed;
            _modalPrimaryAction = null;
        }

        private void OnHeaderMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
        {
            if (e.OriginalSource is DependencyObject)
            {
                DependencyObject cur = (DependencyObject)e.OriginalSource;
                while (cur != null && !(cur is Window))
                {
                    if (cur is Button || cur is TextBox || cur is ComboBox)
                    {
                        return;
                    }
                    cur = VisualTreeHelper.GetParent(cur);
                }
            }

            if (e.ClickCount == 2)
            {
                ToggleFullscreen();
                e.Handled = true;
                return;
            }

            if (_isFullscreen)
            {
                return;
            }

            try
            {
                DragMove();
            }
            catch
            {
            }
        }

        private void OnPreviewKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Escape && _modalOverlay != null && _modalOverlay.Visibility == Visibility.Visible)
            {
                CloseNodeInspectionModal();
                e.Handled = true;
                return;
            }
            if (e.Key == Key.F11)
            {
                ToggleFullscreen();
                e.Handled = true;
                return;
            }
            if (_shortcutKeyHandler != null && _shortcutKeyHandler(e))
            {
                return;
            }
        }

        public void TriggerSyncNow()
        {
            TriggerSync(true);
        }

        private void TriggerSync(bool isManualSync)
        {
            if (_onRefreshRequested != null)
            {
                try
                {
                    _onRefreshRequested(isManualSync);
                }
                catch
                {
                }
            }
            UpdateSyncTimestamp();
        }

        public void UpdateSyncTimestamp()
        {
            if (_syncStampText != null)
            {
                _syncStampText.Text = "Synced " + DateTime.Now.ToString("HH:mm:ss");
            }
        }

        private Rect GetCurrentMonitorWorkAreaDip()
        {
            try
            {
                IntPtr hwnd = new WindowInteropHelper(this).Handle;
                Forms.Screen scr = hwnd != IntPtr.Zero
                    ? Forms.Screen.FromHandle(hwnd)
                    : Forms.Screen.PrimaryScreen;
                if (scr != null)
                {
                    System.Drawing.Rectangle wa = scr.WorkingArea;
                    double scaleX = 1.0;
                    double scaleY = 1.0;
                    PresentationSource src = PresentationSource.FromVisual(this);
                    if (src != null && src.CompositionTarget != null)
                    {
                        Matrix m = src.CompositionTarget.TransformToDevice;
                        if (m.M11 > 0.01) scaleX = m.M11;
                        if (m.M22 > 0.01) scaleY = m.M22;
                    }
                    return new Rect(
                        wa.Left / scaleX,
                        wa.Top / scaleY,
                        Math.Max(760.0, wa.Width / scaleX),
                        Math.Max(480.0, wa.Height / scaleY));
                }
            }
            catch
            {
            }
            return SystemParameters.WorkArea;
        }

        private void UpdateFullscreenButtonVisual()
        {
            if (_fullscreenBtn == null) return;
            string label = _isFullscreen ? "❐ Windowed" : "⛶ Fullscreen";
            Button styled = _isFullscreen
                ? WidgetTheme.MakeTacticalButton(label, WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(8, 3, 8, 3))
                : WidgetTheme.MakeTacticalButton(label, WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 3, 8, 3));
            _fullscreenBtn.Template = styled.Template;
            _fullscreenBtn.Foreground = _isFullscreen ? WidgetTheme.BrushCyan : WidgetTheme.BrushTextPrimary;
            _fullscreenBtn.ToolTip = _isFullscreen
                ? "Restore movable resizable window (F11)"
                : "Expand to borderless monitor Full Screen (F11)";
        }

        private void EnterFullscreenBounds()
        {
            Rect work = GetCurrentMonitorWorkAreaDip();
            if (!_isFullscreen && WindowState == WindowState.Normal && IsLoaded)
            {
                _restoreBounds = new Rect(Left, Top, Width, Height);
            }
            else if (_restoreBounds.Width < MinWidth || _restoreBounds.Height < MinHeight)
            {
                double rw = Math.Min(1280.0, Math.Max(MinWidth, work.Width - 100.0));
                double rh = Math.Min(780.0, Math.Max(MinHeight, work.Height - 90.0));
                _restoreBounds = new Rect(
                    work.Left + Math.Round((work.Width - rw) * 0.5),
                    work.Top + Math.Round((work.Height - rh) * 0.5),
                    rw,
                    rh);
            }

            _isFullscreen = true;
            WindowState = WindowState.Normal;
            ResizeMode = ResizeMode.NoResize;
            _outerBorder.BorderThickness = new Thickness(1);
            Left = work.Left;
            Top = work.Top;
            Width = work.Width;
            Height = work.Height;
            UpdateFullscreenButtonVisual();
        }

        public void MinimizeCleanlyForConsolePivot()
        {
            if (_isFullscreen)
            {
                _restoreFullscreenOnUnminimize = true;
                _isFullscreen = false;
                ResizeMode = ResizeMode.CanResizeWithGrip;
            }
            WindowState = WindowState.Minimized;
        }

        public void ToggleFullscreen()
        {
            if (!_isFullscreen)
            {
                EnterFullscreenBounds();
            }
            else
            {
                _isFullscreen = false;
                WindowState = WindowState.Normal;
                ResizeMode = ResizeMode.CanResizeWithGrip;
                _outerBorder.BorderThickness = new Thickness(1.2);
                Left = _restoreBounds.Left;
                Top = _restoreBounds.Top;
                Width = Math.Max(MinWidth, _restoreBounds.Width);
                Height = Math.Max(MinHeight, _restoreBounds.Height);
                UpdateFullscreenButtonVisual();
            }
        }

        public void SaveRenderedPng(string filePath)
        {
            if (string.IsNullOrEmpty(filePath)) return;
            string dir = Path.GetDirectoryName(filePath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            UpdateLayout();
            int w = Math.Max(320, (int)Math.Round(ActualWidth > 10 ? ActualWidth : Width));
            int h = Math.Max(240, (int)Math.Round(ActualHeight > 10 ? ActualHeight : Height));

            RenderTargetBitmap rtb = new RenderTargetBitmap(w, h, 96.0, 96.0, PixelFormats.Pbgra32);
            rtb.Render(_outerBorder);

            PngBitmapEncoder enc = new PngBitmapEncoder();
            enc.Frames.Add(BitmapFrame.Create(rtb));
            using (FileStream fs = new FileStream(filePath, FileMode.Create, FileAccess.Write, FileShare.Read))
            {
                enc.Save(fs);
            }
        }
    }
}
