using System;
using System.IO;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    /// <summary>
    /// Sleek ENTERPRISE-only right-side Live AI Avatar interaction dock (strictly OFF by default; enabled via the
    /// "AI Avatar" checkbox on the LLM page). Loads sanitized embedded Matrix digital-rain portraits ("face",
    /// "female", "male") directly from WinSecurePC.exe resources so installed deployments never depend on external files.
    /// </summary>
    public sealed class LiveAiAvatarDockControl : Border
    {
        private readonly string _fallbackAssetsDir;
        private readonly Action<string> _onSendPrompt;
        private readonly Action _onRequestHideAvatar;
        private readonly Action<string> _onPresetChanged;
        private StackPanel _chatFeedStack;
        private ScrollViewer _chatScroll;
        private TextBox _promptInputBox;
        private TextBlock _modelBadgeText;
        private Image _avatarImageControl;
        private Button _presetMaleBtn;
        private Button _presetFemaleBtn;
        private Button _presetFaceBtn;
        private string _activePreset = "face";
        private bool _micListening;
        private Button _micBtn;
        private bool _hasRealMessages;

        public string ActivePreset
        {
            get { return _activePreset; }
        }

        public LiveAiAvatarDockControl(
            string fallbackAssetsDir,
            string initialPreset,
            Action<string> onSendPrompt,
            Action onRequestHideAvatar,
            Action<string> onPresetChanged)
        {
            _fallbackAssetsDir = fallbackAssetsDir ?? "";
            _onSendPrompt = onSendPrompt;
            _onRequestHideAvatar = onRequestHideAvatar;
            _onPresetChanged = onPresetChanged;

            Width = 252;
            CornerRadius = new CornerRadius(0);
            BorderThickness = new Thickness(1, 0, 0, 0);
            Padding = new Thickness(10, 6, 6, 6);
            Margin = new Thickness(6, 0, 0, 0);

            BuildLayout();
            SelectAvatarPreset(string.IsNullOrWhiteSpace(initialPreset) ? "face" : initialPreset, false);
            ResetToHonestLiveReadyState();
            RefreshSurfaceColors();
        }

        public static string NormalizePresetKey(string presetKey)
        {
            string norm = (presetKey ?? "face").Trim().ToLowerInvariant();
            if (norm != "male" && norm != "female" && norm != "face") return "face";
            return norm;
        }

        public void SelectAvatarPreset(string presetKey, bool notifyCallback = true)
        {
            string norm = NormalizePresetKey(presetKey);
            _activePreset = norm;

            BitmapImage bmp = TryLoadAvatarBitmap(norm);
            if (_avatarImageControl != null && bmp != null)
            {
                _avatarImageControl.Source = bmp;
            }

            StylePresetButton(_presetMaleBtn, norm == "male");
            StylePresetButton(_presetFemaleBtn, norm == "female");
            StylePresetButton(_presetFaceBtn, norm == "face");

            if (notifyCallback && _onPresetChanged != null)
            {
                _onPresetChanged(norm);
            }
        }

        private BitmapImage TryLoadAvatarBitmap(string normPreset)
        {
            string resName = "WinSecurePC.Avatar." + normPreset + ".jpg";
            try
            {
                Assembly asm = Assembly.GetExecutingAssembly();
                using (Stream resStream = asm.GetManifestResourceStream(resName))
                {
                    if (resStream != null && resStream.Length > 128)
                    {
                        BitmapImage embeddedBmp = new BitmapImage();
                        embeddedBmp.BeginInit();
                        embeddedBmp.CacheOption = BitmapCacheOption.OnLoad;
                        embeddedBmp.StreamSource = resStream;
                        embeddedBmp.EndInit();
                        embeddedBmp.Freeze();
                        return embeddedBmp;
                    }
                }
            }
            catch { }

            try
            {
                string fileName = normPreset == "male"
                    ? "avatar-preset-male.jpg"
                    : (normPreset == "female" ? "avatar-preset-female.jpg" : "avatar-preset-matrix-face.jpg");
                string fullPath = System.IO.Path.Combine(_fallbackAssetsDir, fileName);
                if (File.Exists(fullPath))
                {
                    BitmapImage diskBmp = new BitmapImage();
                    diskBmp.BeginInit();
                    diskBmp.CacheOption = BitmapCacheOption.OnLoad;
                    diskBmp.UriSource = new Uri(fullPath, UriKind.Absolute);
                    diskBmp.EndInit();
                    diskBmp.Freeze();
                    return diskBmp;
                }
            }
            catch { }

            return null;
        }

        private static void StylePresetButton(Button btn, bool active)
        {
            if (btn == null) return;
            btn.Foreground = active ? WidgetTheme.BrushEmerald : WidgetTheme.BrushTextMuted;
            btn.FontWeight = active ? FontWeights.Bold : FontWeights.SemiBold;
        }

        public void RefreshSurfaceColors()
        {
            Background = SurfaceThemePalette.CleanDarkWorkspaceBrush;
            BorderBrush = SurfaceThemePalette.CleanDarkTopShelfLineBrush;
        }

        public void UpdateModelBadge(string modelSummary)
        {
            if (_modelBadgeText != null && !string.IsNullOrWhiteSpace(modelSummary))
            {
                _modelBadgeText.Text = modelSummary.Trim();
            }
        }

        public void ResetToHonestLiveReadyState()
        {
            if (_chatFeedStack == null) return;
            _chatFeedStack.Children.Clear();
            _hasRealMessages = false;
            AppendMessageCard(
                "AI ANALYST · READY",
                WidgetTheme.BrushEmerald,
                "Ready for live forensic triage. Ask about any active socket, process, binary, domain, IP, or firewall event below.");
        }

        /// <summary>
        /// Used strictly during isolated --verify-ui neutral RFC 5737 screenshot capture.
        /// Never invoked during real live user sessions (Global Rule 8 Data Integrity).
        /// </summary>
        public void SeedShowcaseSampleTranscriptForVerifyUi()
        {
            if (_chatFeedStack == null) return;
            _chatFeedStack.Children.Clear();
            _hasRealMessages = true;
            AppendMessageCard(
                "DIRECTOR · AUTO TRIAGE",
                WidgetTheme.BrushEmerald,
                "Blocked outbound C2 beacon from updater-helper.exe (PID 4820) -> 203.0.113.42:443 [RU]. System Baseline & Tripwires verified clean.");
            AppendMessageCard(
                "OPERATOR",
                WidgetTheme.BrushCyan,
                "Check curl.exe TLS status on 198.51.100.84:8443.");
            AppendMessageCard(
                "AI ANALYST · X.509 & GATES",
                WidgetTheme.BrushEmerald,
                "curl.exe (PID 9840) presented an expired staging X.509 cert on 198.51.100.84:8443 [GB]. Binary is Microsoft-signed (0/72 VT); recommend temporary block if unexpected.");
        }

        private void BuildLayout()
        {
            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 0: Header
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 1: Preset Selector (Matrix Face | Female | Male)
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 2: Matrix AI Head + Waveform
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // 3: Live Interaction Stream
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 4: Prompt Input Bar

            // 0. Compact Header
            Grid hdr = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel titleCol = new StackPanel();
            TextBlock titleTb = WidgetTheme.MakeSingleLineText(
                "● LIVE AI ANALYST",
                10.8,
                FontWeights.Bold,
                WidgetTheme.BrushEmerald,
                WidgetTheme.FontMono);
            titleCol.Children.Add(titleTb);

            _modelBadgeText = WidgetTheme.MakeSingleLineText(
                "Active LLM · 5-Layer Gates",
                9.6,
                FontWeights.SemiBold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            titleCol.Children.Add(_modelBadgeText);
            Grid.SetColumn(titleCol, 0);
            hdr.Children.Add(titleCol);

            Button hideBtn = WidgetTheme.MakeTacticalButton(
                "✕",
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.BrushCardAltBg,
                WidgetTheme.BrushBorder,
                new Thickness(6, 1, 6, 1));
            hideBtn.MinHeight = 22;
            hideBtn.ToolTip = "Hide AI Avatar dock (unchecks AI Avatar on LLM page)";
            hideBtn.Click += delegate
            {
                if (_onRequestHideAvatar != null) _onRequestHideAvatar();
            };
            Grid.SetColumn(hideBtn, 1);
            hdr.Children.Add(hideBtn);

            Grid.SetRow(hdr, 0);
            root.Children.Add(hdr);

            // 1. Sleek Unshaded Avatar Style Selector (Matrix Face · Female · Male)
            StackPanel presetBar = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Left,
                Margin = new Thickness(0, 0, 0, 5)
            };

            TextBlock avatarLbl = WidgetTheme.MakeSingleLineText("Avatar:", 9.8, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            avatarLbl.VerticalAlignment = VerticalAlignment.Center;
            avatarLbl.Margin = new Thickness(0, 0, 4, 0);
            presetBar.Children.Add(avatarLbl);

            _presetFaceBtn = WidgetTheme.MakeTacticalButton("Matrix Face", WidgetTheme.BrushEmerald, Brushes.Transparent, Brushes.Transparent, new Thickness(5, 1.5, 5, 1.5));
            _presetFaceBtn.FontSize = 10.4;
            _presetFaceBtn.Click += delegate { SelectAvatarPreset("face", true); };
            presetBar.Children.Add(_presetFaceBtn);

            TextBlock sep1 = WidgetTheme.MakeSingleLineText("·", 10.4, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
            sep1.VerticalAlignment = VerticalAlignment.Center;
            presetBar.Children.Add(sep1);

            _presetFemaleBtn = WidgetTheme.MakeTacticalButton("Female", WidgetTheme.BrushTextMuted, Brushes.Transparent, Brushes.Transparent, new Thickness(5, 1.5, 5, 1.5));
            _presetFemaleBtn.FontSize = 10.4;
            _presetFemaleBtn.Click += delegate { SelectAvatarPreset("female", true); };
            presetBar.Children.Add(_presetFemaleBtn);

            TextBlock sep2 = WidgetTheme.MakeSingleLineText("·", 10.4, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
            sep2.VerticalAlignment = VerticalAlignment.Center;
            presetBar.Children.Add(sep2);

            _presetMaleBtn = WidgetTheme.MakeTacticalButton("Male", WidgetTheme.BrushTextMuted, Brushes.Transparent, Brushes.Transparent, new Thickness(5, 1.5, 5, 1.5));
            _presetMaleBtn.FontSize = 10.4;
            _presetMaleBtn.Click += delegate { SelectAvatarPreset("male", true); };
            presetBar.Children.Add(_presetMaleBtn);

            Grid.SetRow(presetBar, 1);
            root.Children.Add(presetBar);

            // 2. Dark Matrix AI Sentinel Viewport + Sleek Audio Waveform Bar
            SolidColorBrush deepObsidian = new SolidColorBrush(Color.FromRgb(6, 11, 20));
            deepObsidian.Freeze();
            Border headFrame = new Border
            {
                Background = deepObsidian,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1.2),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(0),
                Margin = new Thickness(0, 0, 0, 7),
                ClipToBounds = true
            };
            SurfaceThemePalette.SetExcludeFromSurfaceTint(headFrame, true);

            Grid headGrid = new Grid();
            headGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(184) });
            headGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            _avatarImageControl = new Image
            {
                Stretch = Stretch.Uniform,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
            RenderOptions.SetBitmapScalingMode(_avatarImageControl, BitmapScalingMode.HighQuality);
            Grid.SetRow(_avatarImageControl, 0);
            headGrid.Children.Add(_avatarImageControl);

            // Bottom subtle live waveform + mic row inside headFrame
            Border waveStrip = new Border
            {
                Background = new SolidColorBrush(Color.FromArgb(220, 8, 15, 28)),
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(8, 4, 8, 4)
            };
            SurfaceThemePalette.SetExcludeFromSurfaceTint(waveStrip, true);

            Grid waveGrid = new Grid();
            waveGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            waveGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel barsPanel = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Left
            };
            double[] heights = new double[] { 4, 7, 11, 15, 9, 17, 12, 6, 14, 18, 10, 15, 8, 13, 16, 9, 6, 11, 14, 7, 5 };
            for (int b = 0; b < heights.Length; b++)
            {
                Border bar = new Border
                {
                    Width = 3,
                    Height = heights[b],
                    CornerRadius = new CornerRadius(1.5),
                    Margin = new Thickness(0, 0, 2.5, 0),
                    VerticalAlignment = VerticalAlignment.Center,
                    Background = (b % 3 == 0) ? WidgetTheme.BrushCyan : WidgetTheme.BrushEmerald
                };
                SurfaceThemePalette.SetExcludeFromSurfaceTint(bar, true);
                barsPanel.Children.Add(bar);
            }
            Grid.SetColumn(barsPanel, 0);
            waveGrid.Children.Add(barsPanel);

            _micBtn = WidgetTheme.MakeTacticalButton(
                "🎙 Voice",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(7, 2, 7, 2));
            _micBtn.MinHeight = 22;
            _micBtn.ToolTip = "Toggle live local microphone query input";
            _micBtn.Click += delegate
            {
                _micListening = !_micListening;
                _micBtn.Content = _micListening ? "● Listening" : "🎙 Voice";
            };
            Grid.SetColumn(_micBtn, 1);
            waveGrid.Children.Add(_micBtn);

            waveStrip.Child = waveGrid;
            Grid.SetRow(waveStrip, 1);
            headGrid.Children.Add(waveStrip);

            headFrame.Child = headGrid;
            Grid.SetRow(headFrame, 2);
            root.Children.Add(headFrame);

            // 3. Live Conversation & Threat Triage Feed
            Border feedFrame = new Border
            {
                Background = new SolidColorBrush(Color.FromRgb(8, 14, 26)),
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(6, 6, 6, 6),
                Margin = new Thickness(0, 0, 0, 6)
            };
            SurfaceThemePalette.SetExcludeFromSurfaceTint(feedFrame, true);

            _chatFeedStack = new StackPanel();
            _chatScroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Content = _chatFeedStack
            };
            feedFrame.Child = _chatScroll;
            Grid.SetRow(feedFrame, 3);
            root.Children.Add(feedFrame);

            // 4. Sleek Bottom Live Prompt Bar
            Grid inputRow = new Grid();
            inputRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            inputRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _promptInputBox = new TextBox
            {
                MinHeight = 28,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(7, 3, 7, 3),
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.2,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = "Ask the local/API LLM Analyst about any live socket, process, binary, or alert"
            };
            WidgetTheme.HardenTextInput(_promptInputBox, 512);
            _promptInputBox.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Enter)
                {
                    e.Handled = true;
                    SubmitPrompt();
                }
            };
            Grid.SetColumn(_promptInputBox, 0);
            inputRow.Children.Add(_promptInputBox);

            Button sendBtn = WidgetTheme.MakeTacticalButton(
                "Ask ↗",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(9, 3, 9, 3));
            sendBtn.MinHeight = 28;
            sendBtn.Margin = new Thickness(5, 0, 0, 0);
            sendBtn.Click += delegate { SubmitPrompt(); };
            Grid.SetColumn(sendBtn, 1);
            inputRow.Children.Add(sendBtn);

            Grid.SetRow(inputRow, 4);
            root.Children.Add(inputRow);

            Child = root;
        }

        private void SubmitPrompt()
        {
            string raw = (_promptInputBox != null ? (_promptInputBox.Text ?? "") : "").Trim();
            string q = InputSecurityGuard.SanitizeBoundedText(raw, 512, false);
            if (string.IsNullOrEmpty(q)) return;
            _promptInputBox.Text = "";
            if (!_hasRealMessages && _chatFeedStack != null)
            {
                _chatFeedStack.Children.Clear();
            }
            _hasRealMessages = true;
            AppendMessageCard("OPERATOR", WidgetTheme.BrushCyan, q);
            if (_onSendPrompt != null) _onSendPrompt(q);
            if (_chatScroll != null) _chatScroll.ScrollToEnd();
        }

        public void AppendAssistantReply(string text)
        {
            if (string.IsNullOrWhiteSpace(text)) return;
            _hasRealMessages = true;
            AppendMessageCard("AI ANALYST", WidgetTheme.BrushEmerald, text.Trim());
            if (_chatScroll != null) _chatScroll.ScrollToEnd();
        }

        private void AppendMessageCard(string roleLabel, Brush roleBrush, string body)
        {
            if (_chatFeedStack == null) return;
            while (_chatFeedStack.Children.Count > 60)
            {
                _chatFeedStack.Children.RemoveAt(0);
            }

            Border b = new Border
            {
                Background = new SolidColorBrush(Color.FromRgb(12, 20, 36)),
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(7, 5, 7, 5),
                Margin = new Thickness(0, 0, 0, 5)
            };
            SurfaceThemePalette.SetExcludeFromSurfaceTint(b, true);

            StackPanel sp = new StackPanel();
            sp.Children.Add(WidgetTheme.MakeSingleLineText(roleLabel, 9.4, FontWeights.Bold, roleBrush, WidgetTheme.FontMono));
            sp.Children.Add(new TextBlock
            {
                Text = body ?? "",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.7,
                Foreground = WidgetTheme.BrushTextPrimary,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 2, 0, 0)
            });
            b.Child = sp;
            _chatFeedStack.Children.Add(b);
        }
    }
}
