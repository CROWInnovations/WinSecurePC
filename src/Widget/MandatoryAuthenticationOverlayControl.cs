using System;
using System.Globalization;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Effects;
using System.Windows.Media.Imaging;
using Microsoft.Win32;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    /// <summary>
    /// Compact auto-sizing 3D Gentle-Glow Login &amp; Post-Quantum Access Gate (v6.6.3):
    /// Displays ONLY the About Page Banner (with integrated top-right "X" close button and drag support)
    /// directly above a simple 3D login box with 4 collapsible drop-down tabs:
    ///   0: "Sign In"
    ///   1: "Email/Discord Recovery"
    ///   2: "🔑 License + fail-safe key"
    ///   3: "Windows SSO" ("Windows Login Password" &amp; "Windows Hello Pin")
    /// Bottom status/timeout notification stays strictly hidden until triggered by incorrect logins.
    /// </summary>
    public sealed class MandatoryAuthenticationOverlayControl : Grid
    {
        public const double CompactShellWidth = 600.0;
        public const double CompactAboutBannerHeight = 400.0; // Exact 3:2 aspect ratio for 1536x1024 winsecurepc_banner.png
        public const double AmbientGlowPadding = 16.0;
        public const double PreferredCompactWindowWidth = CompactShellWidth + (AmbientGlowPadding * 2.0);

        private readonly Window _hostWindow;
        private readonly Func<IpcRequest, IpcResponse> _sendIpc;
        private readonly Action<string, ActiveAccountContextDto> _onAuthenticated;
        private readonly MouseButtonEventHandler _dragHandler;
        private readonly Action _onMinimizeToTray;
        private readonly string _baseDir;

        public event Action LayoutSizeChanged;

        private Border _shell3dFrame;
        private Image _aboutBannerImage;
        private Button _bannerCloseBtn;
        private Border _login3dBox;

        private Grid _firstInstallSetupPanel;
        private Grid _signInAndRecoveryPanel;
        private Grid _firstLoginMfaSetupPanel;
        private Grid _secondStepMfaPanel;

        // Second-Step Dedicated MFA Verification Page Controls (shown ONLY when MFA is set up & enabled for the account)
        private SecondStepMfaChallengeDto _activeSecondStepMfaChallenge;
        private TextBlock _secondStepAccountHeadlineText;
        private TextBlock _secondStepMethodHintText;
        private StackPanel _secondStepDispatchButtonsRow;
        private Button _btnSecondStepSendEmailOtp;
        private Button _btnSecondStepSendPhoneOtp;
        private TextBox _secondStepSixDigitBox;
        private TextBlock _secondStepStatusText;

        // First-Login Mandatory MFA Setup Controls (Google/Microsoft Authenticator QR, Verified Email, or Verified Phone)
        private FirstLoginMfaEnrollmentChallengeDto _activeFirstLoginMfaChallenge;
        private string _selectedFirstLoginMfaChannel = "TOTP";
        private TextBlock _firstLoginMfaHeadlineText;
        private Button _btnMethodTotp;
        private Button _btnMethodEmail;
        private Button _btnMethodPhone;
        private Grid _firstLoginTotpQrPanel;
        private Image _firstLoginQrImage;
        private TextBox _firstLoginBase32Box;
        private StackPanel _firstLoginRemoteChannelPanel;
        private TextBlock _firstLoginRemoteDestText;
        private Button _btnFirstLoginSendCode;
        private TextBox _firstLoginSixDigitBox;
        private TextBlock _firstLoginMfaStatusText;

        // First-Install Super Admin Setup Controls
        private TextBox _setupUserBox;
        private PasswordBox _setupPassBox;
        private PasswordBox _setupPassConfirmBox;
        private TextBlock _ecRecoveryKeyReadout;
        private TextBlock _setupMfaSecretReadout;
        private CheckBox _chkLinkWindowsSsoOnSetup;
        private CheckBox _chkAcknowledgeKeySaved;
        private Button _btnCompleteInitialSetup;
        private TextBlock _setupStatusText;
        private string _stagedFormatted120LetterKey = "";
        private string _stagedMfaSecretHex = "";
        private bool _autoStagedOnce;

        // 4 Collapsible Drop-Down Login Tabs
        private static readonly string[] AuthTabTitles = new string[]
        {
            "Sign In",
            "Email/Discord Recovery",
            "\uD83D\uDD11 License + fail-safe key",
            "Windows SSO"
        };

        private int _activeAuthTabIndex;
        private Button[] _authTabButtons;
        private StackPanel[] _authTabViews;
        private Border _dropdownDrawerBorder;
        private TextBlock _dbSeedsBadgeText;

        // Tab 0: Sign In (Local Account Username/Email + Password Only)
        private TextBox _loginUserBox;
        private PasswordBox _loginPassBox;
        private Button _btnLocalSignIn;

        // Tab 1: Email/Discord Recovery
        private TextBox _recAccountBox;
        private ComboBox _recChannelCombo;
        private TextBox _recTokenBox;
        private PasswordBox _recNewPassBox;

        // Tab 2: License + fail-safe key
        private TextBox _emgTargetUserBox;
        private TextBox _emgCustomerIdBox;
        private TextBox _emgLicenseKeyBox;
        private TextBox _emg120LetterEcKeyBox;
        private TextBlock _emgKeyLetterCounterText;
        private PasswordBox _emgNewPassBox;

        // Tab 3: Windows SSO ("Windows Login Password" & "Windows Hello Pin")
        private TextBlock _currentOsIdentityBadge;
        private Button _btnWindowsLoginPassword;
        private Button _btnWindowsHelloPin;

        // Security-Hardened Dynamic Notification Strip (Strictly hidden unless triggered by incorrect login / action)
        private Border _authStatusBanner;
        private TextBlock _authStatusText;

        public MandatoryAuthenticationOverlayControl(
            Window hostWindow,
            Func<IpcRequest, IpcResponse> sendIpc,
            Action<string, ActiveAccountContextDto> onAuthenticated,
            MouseButtonEventHandler dragHandler,
            Action onMinimizeToTray)
            : this(hostWindow, null, sendIpc, onAuthenticated, dragHandler, onMinimizeToTray)
        {
        }

        public MandatoryAuthenticationOverlayControl(
            Window hostWindow,
            string baseDir,
            Func<IpcRequest, IpcResponse> sendIpc,
            Action<string, ActiveAccountContextDto> onAuthenticated,
            MouseButtonEventHandler dragHandler,
            Action onMinimizeToTray)
        {
            _hostWindow = hostWindow;
            _baseDir = ResolveEffectiveBaseDir(baseDir);
            _sendIpc = sendIpc;
            _onAuthenticated = onAuthenticated;
            _dragHandler = dragHandler;
            _onMinimizeToTray = onMinimizeToTray;

            // Deep ambient backdrop supporting the gentle 3D glow surrounding the page
            RadialGradientBrush ambientBackdrop = new RadialGradientBrush();
            ambientBackdrop.Center = new Point(0.5, 0.46);
            ambientBackdrop.GradientOrigin = new Point(0.5, 0.42);
            ambientBackdrop.RadiusX = 0.72;
            ambientBackdrop.RadiusY = 0.72;
            ambientBackdrop.GradientStops.Add(new GradientStop(Color.FromRgb(12, 26, 44), 0.0));
            ambientBackdrop.GradientStops.Add(new GradientStop(Color.FromRgb(6, 12, 24), 0.68));
            ambientBackdrop.GradientStops.Add(new GradientStop(Color.FromRgb(3, 7, 15), 1.0));
            ambientBackdrop.Freeze();
            Background = ambientBackdrop;

            BuildLayout();
        }

        private static string ResolveEffectiveBaseDir(string candidateDir)
        {
            if (!string.IsNullOrEmpty(candidateDir) &&
                File.Exists(Path.Combine(candidateDir, "assets", "winsecurepc_banner.png")))
            {
                return candidateDir;
            }
            string cur = AppDomain.CurrentDomain.BaseDirectory;
            for (int i = 0; i < 5 && !string.IsNullOrEmpty(cur); i++)
            {
                if (File.Exists(Path.Combine(cur, "assets", "winsecurepc_banner.png")))
                {
                    return cur;
                }
                DirectoryInfo parent = Directory.GetParent(cur);
                cur = parent != null ? parent.FullName : null;
            }
            return !string.IsNullOrEmpty(candidateDir) ? candidateDir : AppDomain.CurrentDomain.BaseDirectory;
        }

        private static BitmapImage LoadAboutBannerBitmapUnlocked(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || !File.Exists(path)) return null;
                byte[] bytes = File.ReadAllBytes(path);
                BitmapImage bmp = new BitmapImage();
                using (MemoryStream ms = new MemoryStream(bytes))
                {
                    bmp.BeginInit();
                    bmp.CacheOption = BitmapCacheOption.OnLoad;
                    bmp.StreamSource = ms;
                    bmp.EndInit();
                }
                bmp.Freeze();
                return bmp;
            }
            catch
            {
                return null;
            }
        }

        private static void InvalidateSubtreeMeasure(DependencyObject node)
        {
            if (node == null) return;
            UIElement ui = node as UIElement;
            if (ui != null)
            {
                ui.InvalidateMeasure();
            }
            int count = VisualTreeHelper.GetChildrenCount(node);
            if (count > 0)
            {
                for (int i = 0; i < count; i++)
                {
                    InvalidateSubtreeMeasure(VisualTreeHelper.GetChild(node, i));
                }
            }
            else
            {
                Panel panel = node as Panel;
                if (panel != null)
                {
                    for (int i = 0; i < panel.Children.Count; i++)
                    {
                        InvalidateSubtreeMeasure(panel.Children[i]);
                    }
                }
                else
                {
                    Decorator dec = node as Decorator;
                    if (dec != null && dec.Child != null)
                    {
                        InvalidateSubtreeMeasure(dec.Child);
                    }
                }
            }
        }

        public Size MeasureRequiredCompactWindowSize()
        {
            if (_shell3dFrame == null)
            {
                return new Size(PreferredCompactWindowWidth, CompactAboutBannerHeight + 90.0);
            }
            InvalidateSubtreeMeasure(_shell3dFrame);
            _shell3dFrame.Measure(new Size(CompactShellWidth, double.PositiveInfinity));
            double reqW = Math.Max(CompactShellWidth, _shell3dFrame.DesiredSize.Width) + (AmbientGlowPadding * 2.0);
            double reqH = _shell3dFrame.DesiredSize.Height + (AmbientGlowPadding * 2.0);
            return new Size(reqW, reqH);
        }

        private static Button Make3dActionButton(
            string label,
            Color textColor,
            Color topFillColor,
            Color bottomFillColor,
            Color borderColor,
            Thickness padding,
            double cornerRadius)
        {
            LinearGradientBrush bgGrad = new LinearGradientBrush
            {
                StartPoint = new Point(0, 0),
                EndPoint = new Point(0, 1)
            };
            bgGrad.GradientStops.Add(new GradientStop(topFillColor, 0.0));
            bgGrad.GradientStops.Add(new GradientStop(bottomFillColor, 1.0));
            bgGrad.Freeze();

            LinearGradientBrush hoverGrad = new LinearGradientBrush
            {
                StartPoint = new Point(0, 0),
                EndPoint = new Point(0, 1)
            };
            hoverGrad.GradientStops.Add(new GradientStop(
                Color.FromArgb(topFillColor.A,
                    (byte)Math.Min(255, topFillColor.R + 22),
                    (byte)Math.Min(255, topFillColor.G + 22),
                    (byte)Math.Min(255, topFillColor.B + 22)), 0.0));
            hoverGrad.GradientStops.Add(new GradientStop(
                Color.FromArgb(bottomFillColor.A,
                    (byte)Math.Min(255, bottomFillColor.R + 14),
                    (byte)Math.Min(255, bottomFillColor.G + 14),
                    (byte)Math.Min(255, bottomFillColor.B + 14)), 1.0));
            hoverGrad.Freeze();

            SolidColorBrush fgBrush = new SolidColorBrush(textColor);
            fgBrush.Freeze();
            SolidColorBrush bdBrush = new SolidColorBrush(borderColor);
            bdBrush.Freeze();

            Button btn = new Button
            {
                Content = label ?? "",
                Cursor = Cursors.Hand,
                Foreground = fgBrush,
                Background = bgGrad,
                BorderBrush = bdBrush,
                BorderThickness = new Thickness(1.1),
                FontSize = 11.4,
                FontWeight = FontWeights.SemiBold,
                Padding = padding,
                VerticalAlignment = VerticalAlignment.Center
            };

            FrameworkElementFactory bdFactory = new FrameworkElementFactory(typeof(Border));
            bdFactory.Name = "Btn3dBd";
            bdFactory.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            bdFactory.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            bdFactory.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            bdFactory.SetValue(Border.CornerRadiusProperty, new CornerRadius(cornerRadius));
            bdFactory.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));

            FrameworkElementFactory cpFactory = new FrameworkElementFactory(typeof(ContentPresenter));
            cpFactory.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            cpFactory.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            bdFactory.AppendChild(cpFactory);

            ControlTemplate tmpl = new ControlTemplate(typeof(Button));
            tmpl.VisualTree = bdFactory;

            Trigger hoverTrig = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hoverTrig.Setters.Add(new Setter(Border.BackgroundProperty, hoverGrad, "Btn3dBd"));
            tmpl.Triggers.Add(hoverTrig);

            Trigger pressTrig = new Trigger { Property = System.Windows.Controls.Primitives.ButtonBase.IsPressedProperty, Value = true };
            pressTrig.Setters.Add(new Setter(UIElement.OpacityProperty, 0.86, "Btn3dBd"));
            tmpl.Triggers.Add(pressTrig);

            btn.Template = tmpl;
            return btn;
        }

        private void NotifyLayoutSizeChanged()
        {
            Action handler = LayoutSizeChanged;
            if (handler != null)
            {
                handler();
            }
        }

        private void BuildLayout()
        {
            // Keep internal hidden seed tracker non-null for existing SyncFromAccountContext diagnostics without showing any extra banner
            _dbSeedsBadgeText = new TextBlock { Visibility = Visibility.Collapsed };

            // Outer ambient margin so the gentle 3D glow surrounding the page renders cleanly on all 4 sides
            Grid stage = new Grid
            {
                Margin = new Thickness(AmbientGlowPadding),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Top
            };

            // 3D specular top-lit border brush
            LinearGradientBrush bevel3dBorder = new LinearGradientBrush
            {
                StartPoint = new Point(0, 0),
                EndPoint = new Point(1, 1)
            };
            bevel3dBorder.GradientStops.Add(new GradientStop(Color.FromArgb(210, 52, 211, 153), 0.0));
            bevel3dBorder.GradientStops.Add(new GradientStop(Color.FromArgb(185, 34, 211, 238), 0.45));
            bevel3dBorder.GradientStops.Add(new GradientStop(Color.FromArgb(190, 99, 102, 241), 1.0));
            bevel3dBorder.Freeze();

            _shell3dFrame = new Border
            {
                Width = CompactShellWidth,
                Background = new SolidColorBrush(Color.FromRgb(8, 13, 25)),
                BorderBrush = bevel3dBorder,
                BorderThickness = new Thickness(1.5),
                CornerRadius = new CornerRadius(11),
                SnapsToDevicePixels = true
            };

            // Gentle 3D outer glow surrounding the About banner + login box
            if (RenderOptions.ProcessRenderMode != RenderMode.SoftwareOnly)
            {
                _shell3dFrame.Effect = new DropShadowEffect
                {
                    Color = Color.FromRgb(24, 200, 185),
                    BlurRadius = 22.0,
                    ShadowDepth = 0.0,
                    Opacity = 0.44,
                    RenderingBias = RenderingBias.Performance
                };
            }

            StackPanel shellStack = new StackPanel();

            // =========================================================================
            // 1. ABOUT PAGE BANNER (Full-bleed above login prompt + "X" close on banner)
            // =========================================================================
            Border bannerHost = BuildAboutBannerHeader();
            shellStack.Children.Add(bannerHost);

            // =========================================================================
            // 2. SIMPLE 3D LOGIN BOX DIRECTLY BELOW BANNER (Zero extra wrapper boxes)
            // =========================================================================
            LinearGradientBrush login3dFill = new LinearGradientBrush
            {
                StartPoint = new Point(0, 0),
                EndPoint = new Point(0, 1)
            };
            login3dFill.GradientStops.Add(new GradientStop(Color.FromRgb(16, 25, 44), 0.0));
            login3dFill.GradientStops.Add(new GradientStop(Color.FromRgb(10, 16, 30), 0.45));
            login3dFill.GradientStops.Add(new GradientStop(Color.FromRgb(7, 11, 22), 1.0));
            login3dFill.Freeze();

            _login3dBox = new Border
            {
                Background = login3dFill,
                BorderBrush = new SolidColorBrush(Color.FromArgb(140, 56, 189, 248)),
                BorderThickness = new Thickness(0, 1.2, 0, 0),
                CornerRadius = new CornerRadius(0, 0, 10, 10),
                Padding = new Thickness(14, 8, 14, 12)
            };

            Grid modeHost = new Grid();
            _firstInstallSetupPanel = BuildFirstInstallSetupView();
            _signInAndRecoveryPanel = BuildSignInAndRecoveryView();
            _firstLoginMfaSetupPanel = BuildFirstLoginMandatoryMfaSetupView();
            _secondStepMfaPanel = BuildSecondStepMfaVerificationView();

            _firstInstallSetupPanel.Visibility = Visibility.Collapsed;
            _firstLoginMfaSetupPanel.Visibility = Visibility.Collapsed;
            _secondStepMfaPanel.Visibility = Visibility.Collapsed;
            _signInAndRecoveryPanel.Visibility = Visibility.Visible;

            modeHost.Children.Add(_firstInstallSetupPanel);
            modeHost.Children.Add(_signInAndRecoveryPanel);
            modeHost.Children.Add(_firstLoginMfaSetupPanel);
            modeHost.Children.Add(_secondStepMfaPanel);

            _login3dBox.Child = modeHost;
            shellStack.Children.Add(_login3dBox);

            _shell3dFrame.Child = shellStack;
            stage.Children.Add(_shell3dFrame);
            Children.Add(stage);
        }

        private Border BuildAboutBannerHeader()
        {
            Border bannerContainer = new Border
            {
                Width = CompactShellWidth - 3.0,
                Height = CompactAboutBannerHeight,
                Background = new SolidColorBrush(Color.FromRgb(6, 10, 20)),
                CornerRadius = new CornerRadius(9.5, 9.5, 0, 0),
                ClipToBounds = true,
                Cursor = Cursors.SizeAll
            };

            Grid bannerGrid = new Grid();

            string bannerPath = Path.Combine(_baseDir, "assets", "winsecurepc_banner.png");
            BitmapImage bmp = LoadAboutBannerBitmapUnlocked(bannerPath);
            if (bmp != null)
            {
                _aboutBannerImage = new Image
                {
                    Source = bmp,
                    Stretch = Stretch.UniformToFill,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center
                };
                RenderOptions.SetBitmapScalingMode(_aboutBannerImage, BitmapScalingMode.HighQuality);

                // Rounded top-corner clip so the banner image matches the 3D shell radius cleanly
                RectangleGeometry topRoundedClip = new RectangleGeometry(
                    new Rect(0, 0, CompactShellWidth - 3.0, CompactAboutBannerHeight + 12.0),
                    9.5,
                    9.5);
                topRoundedClip.Freeze();
                bannerGrid.Clip = topRoundedClip;
                bannerGrid.Children.Add(_aboutBannerImage);
            }
            else
            {
                // Safe offline vector fallback if assets folder were ever relocated
                StackPanel fallbackSp = new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center
                };
                fallbackSp.Children.Add(TrayShieldIconRenderer.CreateVectorShieldGraphic(36, WidgetTheme.BrushEmerald));
                TextBlock fbTitle = WidgetTheme.MakeSingleLineText("  WinSecurePC", 26.0, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontUi);
                fbTitle.VerticalAlignment = VerticalAlignment.Center;
                fallbackSp.Children.Add(fbTitle);
                bannerGrid.Children.Add(fallbackSp);
            }

            // Subtle 3D top specular highlight rim across the banner crown
            Border topSpecularHighlight = new Border
            {
                Height = 1.5,
                VerticalAlignment = VerticalAlignment.Top,
                Background = new SolidColorBrush(Color.FromArgb(115, 167, 243, 208)),
                IsHitTestVisible = false
            };
            bannerGrid.Children.Add(topSpecularHighlight);

            // Drag support directly on the About banner (ignoring clicks on the "X" close button)
            bannerGrid.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                DependencyObject src = e.OriginalSource as DependencyObject;
                while (src != null)
                {
                    if (src is Button) return;
                    src = VisualTreeHelper.GetParent(src);
                }
                if (_dragHandler != null)
                {
                    _dragHandler(s, e);
                }
            };

            // Integrated "X" Close Button directly on the top-right corner of the About Banner
            _bannerCloseBtn = Make3dActionButton(
                "X",
                Color.FromRgb(248, 250, 252),
                Color.FromArgb(215, 30, 41, 59),
                Color.FromArgb(230, 15, 23, 42),
                Color.FromArgb(195, 248, 113, 113),
                new Thickness(0),
                6.0);
            _bannerCloseBtn.Width = 28;
            _bannerCloseBtn.Height = 26;
            _bannerCloseBtn.FontSize = 11.5;
            _bannerCloseBtn.FontWeight = FontWeights.Bold;
            _bannerCloseBtn.HorizontalAlignment = HorizontalAlignment.Right;
            _bannerCloseBtn.VerticalAlignment = VerticalAlignment.Top;
            _bannerCloseBtn.Margin = new Thickness(0, 9, 9, 0);
            _bannerCloseBtn.Cursor = Cursors.Hand;
            _bannerCloseBtn.ToolTip = "Close";
            _bannerCloseBtn.Click += delegate
            {
                if (_onMinimizeToTray != null)
                {
                    _onMinimizeToTray();
                }
                else if (_hostWindow != null)
                {
                    _hostWindow.Close();
                }
            };
            bannerGrid.Children.Add(_bannerCloseBtn);

            bannerContainer.Child = bannerGrid;
            return bannerContainer;
        }

        // ============================================================================================
        // MODE 1: FIRST-INSTALL SUPER ADMIN PASSWORD & 120-LETTER ELLIPTIC-CURVE RECOVERY KEY WIZARD
        // ============================================================================================
        private Grid BuildFirstInstallSetupView()
        {
            Grid g = new Grid();
            StackPanel sp = new StackPanel { Margin = new Thickness(2, 4, 2, 2) };

            sp.Children.Add(WidgetTheme.MakeSingleLineText(
                "FIRST-INSTALLATION SUPER ADMIN & 120-LETTER RECOVERY KEY SETUP",
                11.6,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono));

            TextBlock intro = new TextBlock
            {
                Text = "Set your Super Admin password and save or print your 120-letter Elliptic-Curve recovery key before entering WinSecurePC.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.9,
                Foreground = WidgetTheme.BrushTextSecondary,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 3, 0, 10)
            };
            sp.Children.Add(intro);

            Grid formGrid = new Grid();
            formGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(168) });
            formGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            formGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            formGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            formGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            AddFormLabel(formGrid, 0, "Super Admin Username:");
            _setupUserBox = MakeStyledTextBox("superadmin", 64);
            _setupUserBox.Margin = new Thickness(0, 0, 0, 7);
            SetRow(_setupUserBox, 0);
            SetColumn(_setupUserBox, 1);
            formGrid.Children.Add(_setupUserBox);

            AddFormLabel(formGrid, 1, "New Password (>= 10 chars):");
            _setupPassBox = MakeStyledPasswordBox();
            _setupPassBox.Margin = new Thickness(0, 0, 0, 7);
            SetRow(_setupPassBox, 1);
            SetColumn(_setupPassBox, 1);
            formGrid.Children.Add(_setupPassBox);

            AddFormLabel(formGrid, 2, "Confirm Password:");
            _setupPassConfirmBox = MakeStyledPasswordBox();
            SetRow(_setupPassConfirmBox, 2);
            SetColumn(_setupPassConfirmBox, 1);
            formGrid.Children.Add(_setupPassConfirmBox);

            sp.Children.Add(formGrid);

            string curSid, curWinName;
            AdminPrivilegeGuard.TryGetCurrentWindowsUserSidAndName(out curSid, out curWinName);
            string ssoCaption = !string.IsNullOrEmpty(curWinName)
                ? ("Link current Windows OS identity (" + curWinName + ") for Windows SSO")
                : "Link current Windows OS identity for Windows SSO";
            _chkLinkWindowsSsoOnSetup = WidgetTheme.MakeColoredCheckBox(ssoCaption, WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushTextPrimary);
            _chkLinkWindowsSsoOnSetup.IsChecked = true;
            _chkLinkWindowsSsoOnSetup.Margin = new Thickness(0, 8, 0, 10);
            sp.Children.Add(_chkLinkWindowsSsoOnSetup);

            sp.Children.Add(WidgetTheme.MakeSingleLineText(
                "120-LETTER ELLIPTIC-CURVE (P-384 + P-521) RECOVERY KEY  ·  4 ROWS × 30 LETTERS",
                10.1,
                FontWeights.Bold,
                WidgetTheme.BrushAmberBright,
                WidgetTheme.FontMono));

            Border keyDisplayBorder = new Border
            {
                Background = new SolidColorBrush(Color.FromRgb(6, 10, 20)),
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(10, 7, 10, 7),
                Margin = new Thickness(0, 5, 0, 7)
            };
            _ecRecoveryKeyReadout = new TextBlock
            {
                Text = "CLICK 'REGENERATE 120-LETTER EC KEY' BELOW",
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.4,
                LineHeight = 17.5,
                LineStackingStrategy = LineStackingStrategy.BlockLineHeight,
                FontWeight = FontWeights.Bold,
                Foreground = WidgetTheme.BrushEmerald,
                HorizontalAlignment = HorizontalAlignment.Center,
                TextAlignment = TextAlignment.Left
            };
            keyDisplayBorder.Child = _ecRecoveryKeyReadout;
            sp.Children.Add(keyDisplayBorder);

            _setupMfaSecretReadout = WidgetTheme.MakeSingleLineText(
                "Authenticator App MFA: Optional (off by default — pair via QR code anytime in Settings)",
                9.9,
                FontWeights.Normal,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontUi);
            _setupMfaSecretReadout.Margin = new Thickness(0, 0, 0, 8);
            sp.Children.Add(_setupMfaSecretReadout);

            StackPanel actionRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 8) };
            Button btnGenKey = WidgetTheme.MakeTacticalButton(
                "⟳ Regenerate Key",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(10, 4, 10, 4));
            btnGenKey.Height = 32;
            btnGenKey.Margin = new Thickness(0, 0, 7, 0);
            btnGenKey.Click += delegate { StageNewInitialSuperAdminSecrets(); };
            actionRow.Children.Add(btnGenKey);

            Button btnSaveTxt = WidgetTheme.MakeTacticalButton(
                "💾 Save Key (.txt)",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(10, 4, 10, 4));
            btnSaveTxt.Height = 32;
            btnSaveTxt.Margin = new Thickness(0, 0, 7, 0);
            btnSaveTxt.Click += delegate { OnSaveRecoveryKeyToTextFileClicked(); };
            actionRow.Children.Add(btnSaveTxt);

            Button btnPrintKey = WidgetTheme.MakeTacticalButton(
                "🖨 Print Key",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushAmber,
                new Thickness(10, 4, 10, 4));
            btnPrintKey.Height = 32;
            btnPrintKey.Click += delegate { OnPrintRecoveryKeyClicked(); };
            actionRow.Children.Add(btnPrintKey);
            sp.Children.Add(actionRow);

            _chkAcknowledgeKeySaved = WidgetTheme.MakeColoredCheckBox(
                "I have saved or printed my 120-letter Super Admin recovery key",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushTextPrimary);
            _chkAcknowledgeKeySaved.IsChecked = false;
            _chkAcknowledgeKeySaved.Margin = new Thickness(0, 0, 0, 9);
            _chkAcknowledgeKeySaved.Checked += delegate { SyncInitialSetupContinueButtonState(); };
            _chkAcknowledgeKeySaved.Unchecked += delegate { SyncInitialSetupContinueButtonState(); };
            sp.Children.Add(_chkAcknowledgeKeySaved);

            Grid footerRow = new Grid();
            footerRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            footerRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _setupStatusText = new TextBlock
            {
                Text = "",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.2,
                Foreground = WidgetTheme.BrushTextSecondary,
                TextWrapping = TextWrapping.Wrap,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0)
            };
            SetColumn(_setupStatusText, 0);
            footerRow.Children.Add(_setupStatusText);

            _btnCompleteInitialSetup = WidgetTheme.MakeTacticalButton(
                "Complete Setup & Continue →",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(13, 5, 13, 5));
            _btnCompleteInitialSetup.Height = 34;
            _btnCompleteInitialSetup.IsEnabled = false;
            _btnCompleteInitialSetup.Opacity = 0.50;
            _btnCompleteInitialSetup.Click += delegate { OnCompleteInitialSetupClicked(); };
            SetColumn(_btnCompleteInitialSetup, 1);
            footerRow.Children.Add(_btnCompleteInitialSetup);

            sp.Children.Add(footerRow);
            g.Children.Add(sp);
            return g;
        }

        // ============================================================================================
        // MODE 2: 4 COLLAPSIBLE DROP-DOWN TABS DIRECTLY BELOW ABOUT BANNER
        // ============================================================================================
        private Grid BuildSignInAndRecoveryView()
        {
            Grid g = new Grid();
            StackPanel sp = new StackPanel();

            // 4-Tab Bar (Bold 2.5px Cyan underline on active expanded tab, 2.5px transparent on inactive/collapsed)
            Border tabBar = new Border
            {
                BorderBrush = new SolidColorBrush(Color.FromArgb(110, 51, 65, 85)),
                BorderThickness = new Thickness(0, 0, 0, 1),
                Margin = new Thickness(0, 0, 0, 0),
                Padding = new Thickness(0, 2, 0, 0)
            };

            Grid tabGrid = new Grid();
            tabGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            tabGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            tabGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.08, GridUnitType.Star) });
            tabGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _authTabButtons = new Button[AuthTabTitles.Length];
            for (int i = 0; i < AuthTabTitles.Length; i++)
            {
                int captured = i;
                Button tb = WidgetTheme.MakeTacticalButton(
                    AuthTabTitles[i],
                    i == 0 ? WidgetTheme.BrushCyan : WidgetTheme.BrushTextSecondary,
                    Brushes.Transparent,
                    Brushes.Transparent,
                    new Thickness(10, 6, 10, 6));
                tb.FontSize = 11.3;
                tb.Height = 34;
                tb.HorizontalAlignment = HorizontalAlignment.Stretch;
                tb.HorizontalContentAlignment = HorizontalAlignment.Center;
                tb.Margin = new Thickness(i == 0 ? 0 : 4, 0, 0, 0);
                tb.BorderThickness = new Thickness(0, 0, 0, 2.5);
                tb.ToolTip = "Click to expand or collapse " + AuthTabTitles[i];
                tb.Click += delegate { ToggleAuthTab(captured); };
                _authTabButtons[i] = tb;
                SetColumn(tb, i);
                tabGrid.Children.Add(tb);
            }
            tabBar.Child = tabGrid;
            sp.Children.Add(tabBar);

            // Collapsible 3D Drop-Down Compartment fitting directly in the space below the tab strip
            LinearGradientBrush drawerGrad = new LinearGradientBrush
            {
                StartPoint = new Point(0, 0),
                EndPoint = new Point(0, 1)
            };
            drawerGrad.GradientStops.Add(new GradientStop(Color.FromArgb(145, 8, 13, 25), 0.0));
            drawerGrad.GradientStops.Add(new GradientStop(Color.FromArgb(95, 11, 18, 33), 1.0));
            drawerGrad.Freeze();

            _dropdownDrawerBorder = new Border
            {
                Background = drawerGrad,
                Padding = new Thickness(6, 12, 6, 4)
            };

            Grid drawerHost = new Grid();
            _authTabViews = new StackPanel[]
            {
                BuildSignInTab(),
                BuildEmailAndDiscordRecoveryTab(),
                BuildLicenseAndEcKeyFailSafeTab(),
                BuildWindowsSsoTab()
            };
            for (int i = 0; i < _authTabViews.Length; i++)
            {
                _authTabViews[i].Visibility = i == 0 ? Visibility.Visible : Visibility.Collapsed;
                drawerHost.Children.Add(_authTabViews[i]);
            }
            _dropdownDrawerBorder.Child = drawerHost;
            sp.Children.Add(_dropdownDrawerBorder);

            // Security Feature: Bottom status / timeout / login-limit notice stays STRICTLY HIDDEN
            // unless triggered by an incorrect login or explicit recovery action!
            _authStatusText = new TextBlock
            {
                Text = "",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.8,
                FontWeight = FontWeights.SemiBold,
                Foreground = WidgetTheme.BrushCrimsonBright,
                TextWrapping = TextWrapping.Wrap
            };
            _authStatusBanner = new Border
            {
                Background = new SolidColorBrush(Color.FromArgb(36, 239, 68, 68)),
                BorderBrush = WidgetTheme.BrushCrimson,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(4, 8, 4, 0),
                Visibility = Visibility.Collapsed,
                Child = _authStatusText
            };
            sp.Children.Add(_authStatusBanner);

            g.Children.Add(sp);
            SelectAuthTab(0);
            return g;
        }

        private void SetAuthStatusNotification(string message, Brush foreground)
        {
            if (_authStatusText == null || _authStatusBanner == null) return;
            string clean = (message ?? "").Trim();
            if (string.IsNullOrEmpty(clean))
            {
                _authStatusText.Text = "";
                if (_authStatusBanner.Visibility != Visibility.Collapsed)
                {
                    _authStatusBanner.Visibility = Visibility.Collapsed;
                    NotifyLayoutSizeChanged();
                }
                return;
            }

            Brush fg = foreground ?? WidgetTheme.BrushCrimsonBright;
            _authStatusText.Text = clean;
            _authStatusText.Foreground = fg;

            if (ReferenceEquals(fg, WidgetTheme.BrushEmerald))
            {
                _authStatusBanner.BorderBrush = WidgetTheme.BrushEmerald;
                _authStatusBanner.Background = new SolidColorBrush(Color.FromArgb(30, 16, 185, 129));
            }
            else if (ReferenceEquals(fg, WidgetTheme.BrushAmberBright))
            {
                _authStatusBanner.BorderBrush = WidgetTheme.BrushAmber;
                _authStatusBanner.Background = new SolidColorBrush(Color.FromArgb(32, 245, 158, 11));
            }
            else
            {
                _authStatusBanner.BorderBrush = WidgetTheme.BrushCrimson;
                _authStatusBanner.Background = new SolidColorBrush(Color.FromArgb(38, 239, 68, 68));
            }

            bool wasCollapsed = (_authStatusBanner.Visibility != Visibility.Visible);
            _authStatusBanner.Visibility = Visibility.Visible;
            if (wasCollapsed)
            {
                NotifyLayoutSizeChanged();
            }
        }

        public void ClearAuthStatusNotification()
        {
            SetAuthStatusNotification("", null);
        }

        // TAB 0: "Sign In" (Local Username/Email + Password + Sign In button ONLY)
        private StackPanel BuildSignInTab()
        {
            StackPanel sp = new StackPanel();

            Grid fg = new Grid { Margin = new Thickness(0, 2, 0, 10) };
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(148) });
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            fg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            fg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            AddFormLabel(fg, 0, "Username or Email:");
            _loginUserBox = MakeStyledTextBox("", 96);
            _loginUserBox.Margin = new Thickness(0, 0, 0, 8);
            _loginUserBox.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Enter) _loginPassBox.Focus();
            };
            SetRow(_loginUserBox, 0);
            SetColumn(_loginUserBox, 1);
            fg.Children.Add(_loginUserBox);

            AddFormLabel(fg, 1, "Account Password:");
            _loginPassBox = MakeStyledPasswordBox();
            _loginPassBox.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Enter) OnLocalPasswordSignInClicked();
            };
            SetRow(_loginPassBox, 1);
            SetColumn(_loginPassBox, 1);
            fg.Children.Add(_loginPassBox);

            sp.Children.Add(fg);

            _btnLocalSignIn = Make3dActionButton(
                "Sign In",
                Color.FromRgb(110, 231, 183),
                Color.FromRgb(14, 58, 47),
                Color.FromRgb(8, 36, 30),
                Color.FromRgb(16, 185, 129),
                new Thickness(24, 6, 24, 6),
                6.0);
            _btnLocalSignIn.Height = 34;
            _btnLocalSignIn.HorizontalAlignment = HorizontalAlignment.Right;
            _btnLocalSignIn.Click += delegate { OnLocalPasswordSignInClicked(); };
            sp.Children.Add(_btnLocalSignIn);

            return sp;
        }

        // TAB 1: "Email/Discord Recovery"
        private StackPanel BuildEmailAndDiscordRecoveryTab()
        {
            StackPanel sp = new StackPanel();

            Grid fg = new Grid { Margin = new Thickness(0, 2, 0, 10) };
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(168) });
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            for (int r = 0; r < 4; r++) fg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            AddFormLabel(fg, 0, "Account Username / Email:");
            _recAccountBox = MakeStyledTextBox("", 120);
            _recAccountBox.Margin = new Thickness(0, 0, 0, 8);
            SetRow(_recAccountBox, 0);
            SetColumn(_recAccountBox, 1);
            fg.Children.Add(_recAccountBox);

            AddFormLabel(fg, 1, "Verified Channel:");
            Grid chRow = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            chRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            chRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            _recChannelCombo = WidgetTheme.MakeDarkComboBox(false, "Verified recovery channel linked to this account");
            _recChannelCombo.Items.Add("Email — Verified Account Email (TLS)");
            _recChannelCombo.Items.Add("Discord — Linked Account Discord (TLS)");
            _recChannelCombo.SelectedIndex = 0;
            _recChannelCombo.Height = 32;
            _recChannelCombo.Margin = new Thickness(0, 0, 8, 0);
            SetColumn(_recChannelCombo, 0);
            chRow.Children.Add(_recChannelCombo);

            Button btnSendTok = Make3dActionButton(
                "Send 15m Token",
                Color.FromRgb(103, 232, 249),
                Color.FromRgb(14, 52, 74),
                Color.FromRgb(9, 33, 49),
                Color.FromRgb(34, 211, 238),
                new Thickness(12, 5, 12, 5),
                6.0);
            btnSendTok.Height = 32;
            btnSendTok.Click += delegate { OnRequestRecoveryTokenClicked(); };
            SetColumn(btnSendTok, 1);
            chRow.Children.Add(btnSendTok);
            SetRow(chRow, 1);
            SetColumn(chRow, 1);
            fg.Children.Add(chRow);

            AddFormLabel(fg, 2, "Recovery Token (WSPCREC-):");
            _recTokenBox = MakeStyledTextBox("", 96);
            _recTokenBox.FontFamily = WidgetTheme.FontMono;
            _recTokenBox.Margin = new Thickness(0, 0, 0, 8);
            SetRow(_recTokenBox, 2);
            SetColumn(_recTokenBox, 1);
            fg.Children.Add(_recTokenBox);

            AddFormLabel(fg, 3, "New Account Password:");
            _recNewPassBox = MakeStyledPasswordBox();
            SetRow(_recNewPassBox, 3);
            SetColumn(_recNewPassBox, 1);
            fg.Children.Add(_recNewPassBox);

            sp.Children.Add(fg);

            Button btnRedeem = Make3dActionButton(
                "Redeem Token & Reset Password",
                Color.FromRgb(110, 231, 183),
                Color.FromRgb(14, 58, 47),
                Color.FromRgb(8, 36, 30),
                Color.FromRgb(16, 185, 129),
                new Thickness(15, 6, 15, 6),
                6.0);
            btnRedeem.Height = 34;
            btnRedeem.HorizontalAlignment = HorizontalAlignment.Right;
            btnRedeem.Click += delegate { OnRedeemRecoveryTokenClicked(); };
            sp.Children.Add(btnRedeem);

            return sp;
        }

        // TAB 2: "🔑 License + fail-safe key"
        private StackPanel BuildLicenseAndEcKeyFailSafeTab()
        {
            StackPanel sp = new StackPanel();

            Grid fg = new Grid { Margin = new Thickness(0, 2, 0, 10) };
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(176) });
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            for (int r = 0; r < 5; r++) fg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            AddFormLabel(fg, 0, "Account to Reset:");
            _emgTargetUserBox = MakeStyledTextBox("", 96);
            _emgTargetUserBox.Margin = new Thickness(0, 0, 0, 7);
            SetRow(_emgTargetUserBox, 0);
            SetColumn(_emgTargetUserBox, 1);
            fg.Children.Add(_emgTargetUserBox);

            AddFormLabel(fg, 1, "License Customer ID:");
            _emgCustomerIdBox = MakeStyledTextBox("", 96);
            _emgCustomerIdBox.Margin = new Thickness(0, 0, 0, 7);
            SetRow(_emgCustomerIdBox, 1);
            SetColumn(_emgCustomerIdBox, 1);
            fg.Children.Add(_emgCustomerIdBox);

            AddFormLabel(fg, 2, "Active PQC License Key:");
            _emgLicenseKeyBox = MakeStyledTextBox("", 16384);
            _emgLicenseKeyBox.FontFamily = WidgetTheme.FontMono;
            _emgLicenseKeyBox.Margin = new Thickness(0, 0, 0, 7);
            SetRow(_emgLicenseKeyBox, 2);
            SetColumn(_emgLicenseKeyBox, 1);
            fg.Children.Add(_emgLicenseKeyBox);

            StackPanel keyLabelCol = new StackPanel { Margin = new Thickness(0, 2, 10, 7) };
            keyLabelCol.Children.Add(WidgetTheme.MakeSingleLineText(
                "120-Letter Fail-Safe Key:",
                10.8,
                FontWeights.SemiBold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontUi));
            _emgKeyLetterCounterText = WidgetTheme.MakeSingleLineText(
                "0 / 120 letters (A–Z)",
                9.9,
                FontWeights.Bold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            _emgKeyLetterCounterText.Margin = new Thickness(0, 4, 0, 5);
            keyLabelCol.Children.Add(_emgKeyLetterCounterText);

            Button btnLoadKeyTxt = Make3dActionButton(
                "💾 Load Key (.txt)",
                Color.FromRgb(103, 232, 249),
                Color.FromRgb(14, 52, 74),
                Color.FromRgb(9, 33, 49),
                Color.FromRgb(34, 211, 238),
                new Thickness(10, 4, 10, 4),
                5.5);
            btnLoadKeyTxt.Height = 30;
            btnLoadKeyTxt.HorizontalAlignment = HorizontalAlignment.Left;
            btnLoadKeyTxt.ToolTip = "Load your saved WinSecurePC 120-letter recovery key certificate (.txt)";
            btnLoadKeyTxt.Click += delegate { OnLoadRecoveryKeyFromTextFileClicked(); };
            keyLabelCol.Children.Add(btnLoadKeyTxt);
            SetRow(keyLabelCol, 3);
            SetColumn(keyLabelCol, 0);
            fg.Children.Add(keyLabelCol);

            _emg120LetterEcKeyBox = new TextBox
            {
                Text = "",
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushEmerald,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 5, 8, 5),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.2,
                Height = 76,
                AcceptsReturn = true,
                TextWrapping = TextWrapping.Wrap,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                VerticalContentAlignment = VerticalAlignment.Top,
                Margin = new Thickness(0, 0, 0, 7),
                ToolTip = "Enter or load your 120-letter Super Admin fail-safe key"
            };
            WidgetTheme.HardenTextInput(_emg120LetterEcKeyBox, 4096);
            _emg120LetterEcKeyBox.TextChanged += delegate { UpdateEmergencyRecoveryKeyCounterBadge(); };
            SetRow(_emg120LetterEcKeyBox, 3);
            SetColumn(_emg120LetterEcKeyBox, 1);
            fg.Children.Add(_emg120LetterEcKeyBox);

            AddFormLabel(fg, 4, "New Password (>= 10 chars):");
            _emgNewPassBox = MakeStyledPasswordBox();
            SetRow(_emgNewPassBox, 4);
            SetColumn(_emgNewPassBox, 1);
            fg.Children.Add(_emgNewPassBox);

            sp.Children.Add(fg);

            Button btnEmg = Make3dActionButton(
                "Verify License + Fail-Safe Key & Reset Password",
                Color.FromRgb(253, 224, 71),
                Color.FromRgb(69, 42, 10),
                Color.FromRgb(45, 26, 5),
                Color.FromRgb(245, 158, 11),
                new Thickness(15, 6, 15, 6),
                6.0);
            btnEmg.Height = 34;
            btnEmg.HorizontalAlignment = HorizontalAlignment.Right;
            btnEmg.Click += delegate { OnEmergencyLicenseRecoveryClicked(); };
            sp.Children.Add(btnEmg);

            return sp;
        }

        // TAB 3: "Windows SSO" ("Windows Login Password" & "Windows Hello Pin" ONLY)
        private StackPanel BuildWindowsSsoTab()
        {
            StackPanel sp = new StackPanel();

            string sidNow, winUserNow;
            AdminPrivilegeGuard.TryGetCurrentWindowsUserSidAndName(out sidNow, out winUserNow);
            _currentOsIdentityBadge = WidgetTheme.MakeSingleLineText(
                "Local Windows Account: " + (string.IsNullOrEmpty(winUserNow) ? "Current Interactive Windows Session" : winUserNow),
                11.0,
                FontWeights.SemiBold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontUi);
            _currentOsIdentityBadge.Margin = new Thickness(0, 2, 0, 12);
            sp.Children.Add(_currentOsIdentityBadge);

            Grid ssoBtnGrid = new Grid();
            ssoBtnGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            ssoBtnGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            ssoBtnGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _btnWindowsLoginPassword = Make3dActionButton(
                "Windows Login Password",
                Color.FromRgb(125, 211, 252),
                Color.FromRgb(15, 52, 78),
                Color.FromRgb(9, 32, 50),
                Color.FromRgb(56, 189, 248),
                new Thickness(14, 6, 14, 6),
                6.5);
            _btnWindowsLoginPassword.Height = 36;
            _btnWindowsLoginPassword.HorizontalAlignment = HorizontalAlignment.Stretch;
            _btnWindowsLoginPassword.HorizontalContentAlignment = HorizontalAlignment.Center;
            _btnWindowsLoginPassword.ToolTip = "Authenticate using your local Windows OS login password";
            _btnWindowsLoginPassword.Click += delegate { OnWindowsLoginPasswordSsoClicked(); };
            SetColumn(_btnWindowsLoginPassword, 0);
            ssoBtnGrid.Children.Add(_btnWindowsLoginPassword);

            _btnWindowsHelloPin = Make3dActionButton(
                "Windows Hello Pin",
                Color.FromRgb(110, 231, 183),
                Color.FromRgb(14, 58, 47),
                Color.FromRgb(8, 36, 30),
                Color.FromRgb(16, 185, 129),
                new Thickness(14, 6, 14, 6),
                6.5);
            _btnWindowsHelloPin.Height = 36;
            _btnWindowsHelloPin.HorizontalAlignment = HorizontalAlignment.Stretch;
            _btnWindowsHelloPin.HorizontalContentAlignment = HorizontalAlignment.Center;
            _btnWindowsHelloPin.ToolTip = "Authenticate using your Windows Hello PIN";
            _btnWindowsHelloPin.Click += delegate { OnWindowsHelloPinSsoClicked(); };
            SetColumn(_btnWindowsHelloPin, 2);
            ssoBtnGrid.Children.Add(_btnWindowsHelloPin);

            sp.Children.Add(ssoBtnGrid);
            return sp;
        }

        public void ToggleAuthTab(int index)
        {
            if (_authTabViews == null || index < 0 || index >= _authTabViews.Length) return;
            if (_activeAuthTabIndex == index &&
                _dropdownDrawerBorder != null &&
                _dropdownDrawerBorder.Visibility == Visibility.Visible)
            {
                CollapseAllAuthTabs();
            }
            else
            {
                SelectAuthTab(index);
            }
        }

        public void CollapseAllAuthTabs()
        {
            _activeAuthTabIndex = -1;
            if (_dropdownDrawerBorder != null)
            {
                _dropdownDrawerBorder.Visibility = Visibility.Collapsed;
            }
            if (_authTabViews != null)
            {
                for (int i = 0; i < _authTabViews.Length; i++)
                {
                    _authTabViews[i].Visibility = Visibility.Collapsed;
                }
            }
            ApplyAuthTabButtonStyles();
            NotifyLayoutSizeChanged();
        }

        public void SelectAuthTab(int index)
        {
            if (_authTabViews == null) return;
            if (index < 0)
            {
                CollapseAllAuthTabs();
                return;
            }
            if (index >= _authTabViews.Length) index = 0;

            _activeAuthTabIndex = index;
            if (_dropdownDrawerBorder != null)
            {
                _dropdownDrawerBorder.Visibility = Visibility.Visible;
            }
            for (int i = 0; i < _authTabViews.Length; i++)
            {
                _authTabViews[i].Visibility = (i == index) ? Visibility.Visible : Visibility.Collapsed;
            }
            ApplyAuthTabButtonStyles();
            NotifyLayoutSizeChanged();
        }

        private void ApplyAuthTabButtonStyles()
        {
            if (_authTabButtons == null) return;
            for (int i = 0; i < _authTabButtons.Length; i++)
            {
                Button btn = _authTabButtons[i];
                if (btn == null) continue;
                bool act = (_dropdownDrawerBorder != null &&
                            _dropdownDrawerBorder.Visibility == Visibility.Visible &&
                            i == _activeAuthTabIndex);
                btn.Foreground = act ? WidgetTheme.BrushCyan : WidgetTheme.BrushTextSecondary;
                btn.FontWeight = act ? FontWeights.Bold : FontWeights.SemiBold;
                btn.Background = act ? WidgetTheme.BrushCyanDim : Brushes.Transparent;
                btn.BorderBrush = act ? WidgetTheme.BrushCyan : Brushes.Transparent;
                btn.BorderThickness = new Thickness(0, 0, 0, 2.5);
            }
        }

        public void ResetTransientMfaChallenges()
        {
            _activeFirstLoginMfaChallenge = null;
            _activeSecondStepMfaChallenge = null;
            if (_firstLoginSixDigitBox != null) _firstLoginSixDigitBox.Text = "";
            if (_secondStepSixDigitBox != null) _secondStepSixDigitBox.Text = "";
            if (_firstLoginMfaSetupPanel != null) _firstLoginMfaSetupPanel.Visibility = Visibility.Collapsed;
            if (_secondStepMfaPanel != null) _secondStepMfaPanel.Visibility = Visibility.Collapsed;
            if (_firstInstallSetupPanel != null && _firstInstallSetupPanel.Visibility != Visibility.Visible && _signInAndRecoveryPanel != null)
            {
                _signInAndRecoveryPanel.Visibility = Visibility.Visible;
            }
            ClearAuthStatusNotification();
            NotifyLayoutSizeChanged();
        }

        public void SyncFromAccountContext(ActiveAccountContextDto ctx)
        {
            if (ctx != null && !string.IsNullOrEmpty(ctx.UserDbSeedFingerprintShort) && !string.IsNullOrEmpty(ctx.PasswordDbSeedFingerprintShort))
            {
                _dbSeedsBadgeText.Text = string.Format(CultureInfo.InvariantCulture,
                    "PQC USER DB [SEED {0}…]  ·  SEPARATE PQC PASSWORD DB [SEED {1}…]",
                    ctx.UserDbSeedFingerprintShort,
                    ctx.PasswordDbSeedFingerprintShort);
            }

            bool needsSetup = (ctx != null && ctx.RequiresInitialSuperAdminSetup);
            if (!needsSetup)
            {
                if ((_activeSecondStepMfaChallenge != null && _secondStepMfaPanel != null && _secondStepMfaPanel.Visibility == Visibility.Visible) ||
                    (_activeFirstLoginMfaChallenge != null && _firstLoginMfaSetupPanel != null && _firstLoginMfaSetupPanel.Visibility == Visibility.Visible))
                {
                    return;
                }
            }

            bool modeChanged = (_firstInstallSetupPanel.Visibility == Visibility.Visible) != needsSetup;
            _activeFirstLoginMfaChallenge = null;
            _activeSecondStepMfaChallenge = null;
            if (_firstLoginMfaSetupPanel != null) _firstLoginMfaSetupPanel.Visibility = Visibility.Collapsed;
            if (_secondStepMfaPanel != null) _secondStepMfaPanel.Visibility = Visibility.Collapsed;
            _firstInstallSetupPanel.Visibility = needsSetup ? Visibility.Visible : Visibility.Collapsed;
            _signInAndRecoveryPanel.Visibility = needsSetup ? Visibility.Collapsed : Visibility.Visible;

            if (needsSetup)
            {
                if (!string.IsNullOrEmpty(ctx.InitialSuperAdminUsername) && string.IsNullOrEmpty(_setupUserBox.Text))
                {
                    _setupUserBox.Text = ctx.InitialSuperAdminUsername;
                }
                if (!_autoStagedOnce && string.IsNullOrEmpty(_stagedFormatted120LetterKey))
                {
                    _autoStagedOnce = true;
                    StageNewInitialSuperAdminSecrets();
                }
            }

            if (modeChanged)
            {
                NotifyLayoutSizeChanged();
            }
        }

        private static string FormatNumbered4RowDisplay(string formatted4RowKey)
        {
            if (string.IsNullOrWhiteSpace(formatted4RowKey)) return "";
            string[] rows = formatted4RowKey.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            if (rows.Length != 4) return formatted4RowKey;
            StringBuilder sb = new StringBuilder(220);
            sb.Append("Row 1 (001-030):  ").Append(rows[0].Trim()).Append('\n');
            sb.Append("Row 2 (031-060):  ").Append(rows[1].Trim()).Append('\n');
            sb.Append("Row 3 (061-090):  ").Append(rows[2].Trim()).Append('\n');
            sb.Append("Row 4 (091-120):  ").Append(rows[3].Trim());
            return sb.ToString();
        }

        public void ConfigureShowcaseFirstInstallPreview()
        {
            _firstInstallSetupPanel.Visibility = Visibility.Visible;
            _signInAndRecoveryPanel.Visibility = Visibility.Collapsed;
            _dbSeedsBadgeText.Text = "PQC USER DB [SEED 7f3a91c4e02b…]  ·  SEPARATE PQC PASSWORD DB [SEED c94d18b7a503…]";
            _setupUserBox.Text = "secadmin";
            _stagedFormatted120LetterKey =
                "QWRTY-PLKJH-GFDSA-ZXCVB-NMJKL-POIUY\n" +
                "MNBVC-XZASD-FGHJK-LPOIU-YTREW-QAZWS\n" +
                "XEDCR-FVTGB-YHNUJ-MIKOL-PLOKM-IJNUH\n" +
                "BYGVT-FCRDX-ESZWA-QPLMN-KOIJU-HYGTF";
            _stagedMfaSecretHex = "";
            _ecRecoveryKeyReadout.Text = FormatNumbered4RowDisplay(_stagedFormatted120LetterKey);
            _setupMfaSecretReadout.Text = "Authenticator App MFA: Optional (off by default — pair via QR code anytime in Settings)";
            _chkLinkWindowsSsoOnSetup.Content = "Link current Windows OS identity (SECOPS-HOST01\\secadmin) for Windows SSO";
            _chkLinkWindowsSsoOnSetup.IsChecked = true;
            _chkAcknowledgeKeySaved.IsChecked = true;
            SyncInitialSetupContinueButtonState();
            NotifyLayoutSizeChanged();
        }

        public void ConfigureShowcaseLoginAndRecoveryPreview()
        {
            ResetTransientMfaChallenges();
            _firstInstallSetupPanel.Visibility = Visibility.Collapsed;
            _signInAndRecoveryPanel.Visibility = Visibility.Visible;
            _dbSeedsBadgeText.Text = "PQC USER DB [SEED 7f3a91c4e02b…]  ·  SEPARATE PQC PASSWORD DB [SEED c94d18b7a503…]";
            _loginUserBox.Text = "secadmin";
            _currentOsIdentityBadge.Text = "Local Windows Account: SECOPS-HOST01\\secadmin";
            ClearAuthStatusNotification();
            SelectAuthTab(0);
        }

        public void ConfigureShowcaseSecondStepMfaPreview()
        {
            _dbSeedsBadgeText.Text = "PQC USER DB [SEED 7f3a91c4e02b…]  ·  SEPARATE PQC PASSWORD DB [SEED c94d18b7a503…]";
            EnterSecondStepMfaVerification(new SecondStepMfaChallengeDto
            {
                RequiresSecondStepMfa = true,
                ChallengeTicket = "WSPCMFA2ND-SHOWCASE",
                AccountId = "ACC-SECADMIN",
                Username = "secadmin",
                Role = SubscriptionRoles.SuperAdmin,
                ActiveMfaMethod = "TOTP",
                AuthenticatorAvailable = true,
                EmailChannelAvailable = true,
                MaskedEmail = "se***@corp.example",
                PhoneChannelAvailable = false,
                MaskedPhone = ""
            }, "Primary credentials verified for 'secadmin'. Enter your 6-digit MFA code to unlock WinSecurePC.");
        }

        public void ConfigureShowcaseEmergency120LetterLoaderPreview()
        {
            _firstInstallSetupPanel.Visibility = Visibility.Collapsed;
            _signInAndRecoveryPanel.Visibility = Visibility.Visible;
            _dbSeedsBadgeText.Text = "PQC USER DB [SEED 7f3a91c4e02b…]  ·  SEPARATE PQC PASSWORD DB [SEED c94d18b7a503…]";
            SelectAuthTab(2);
            _emgTargetUserBox.Text = "secadmin";
            _emgCustomerIdBox.Text = "ENT-SECOPS-2026";
            _emgLicenseKeyBox.Text = "WSPCLIC1-ENT-MLDSA87-9F4C2A7E1B80D365A4C9E012...";
            _emg120LetterEcKeyBox.Text =
                "QWRTY-PLKJH-GFDSA-ZXCVB-NMJKL-POIUY\n" +
                "MNBVC-XZASD-FGHJK-LPOIU-YTREW-QAZWS\n" +
                "XEDCR-FVTGB-YHNUJ-MIKOL-PLOKM-IJNUH\n" +
                "BYGVT-FCRDX-ESZWA-QPLMN-KOIJU-HYGTF";
            UpdateEmergencyRecoveryKeyCounterBadge();
            ClearAuthStatusNotification();
        }

        public void ConfigureShowcaseTriggeredTimeoutNoticeForPreview(string timeoutMessage)
        {
            SetAuthStatusNotification(timeoutMessage, WidgetTheme.BrushCrimsonBright);
        }

        private void SyncInitialSetupContinueButtonState()
        {
            bool ready = (_chkAcknowledgeKeySaved != null && _chkAcknowledgeKeySaved.IsChecked == true) &&
                         !string.IsNullOrEmpty(_stagedFormatted120LetterKey);
            if (_btnCompleteInitialSetup != null)
            {
                _btnCompleteInitialSetup.IsEnabled = ready;
                _btnCompleteInitialSetup.Opacity = ready ? 1.0 : 0.50;
            }
        }

        private void StageNewInitialSuperAdminSecrets()
        {
            if (_sendIpc == null) return;
            IpcResponse r = _sendIpc(new IpcRequest { Command = "ACCOUNT_STAGE_INITIAL_SETUP" });
            if (r != null && r.Ok && !string.IsNullOrEmpty(r.ExtraMeta))
            {
                string[] parts = r.ExtraMeta.Split('|');
                _stagedFormatted120LetterKey = parts.Length > 0 ? parts[0] : "";
                _stagedMfaSecretHex = parts.Length > 1 ? parts[1] : "";
                string superUser = parts.Length > 3 ? parts[3] : "";
                if (!string.IsNullOrEmpty(superUser)) _setupUserBox.Text = superUser;

                _ecRecoveryKeyReadout.Text = FormatNumbered4RowDisplay(_stagedFormatted120LetterKey);
                _setupMfaSecretReadout.Text = "Authenticator App MFA: Optional (off by default — pair via QR code anytime in Settings)";
                _chkAcknowledgeKeySaved.IsChecked = false;
                SyncInitialSetupContinueButtonState();
                _setupStatusText.Text = "Generated fresh 120-letter recovery key. Save or print it, then check the box above.";
                _setupStatusText.Foreground = WidgetTheme.BrushEmerald;
            }
            else
            {
                _setupStatusText.Text = r != null ? r.Message : "Could not generate 120-letter recovery key.";
                _setupStatusText.Foreground = WidgetTheme.BrushCrimsonBright;
            }
            NotifyLayoutSizeChanged();
        }

        private string BuildRecoveryKeyExportCertificateText()
        {
            string rawLettersOnly = (_stagedFormatted120LetterKey ?? "").Replace("-", "").Replace("\r", "").Replace("\n", "").Trim();
            StringBuilder sb = new StringBuilder(1024);
            sb.AppendLine("========================================================================");
            sb.AppendLine("WINSECUREPC POST-QUANTUM SUPER ADMIN RECOVERY CERTIFICATE (120 LETTERS)");
            sb.AppendLine("========================================================================");
            sb.AppendLine("Generated (UTC):        " + DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture));
            sb.AppendLine("Super Admin Account:    " + ((_setupUserBox.Text ?? "").Trim()));
            sb.AppendLine("Elliptic-Curve Seed:    NIST P-384 + NIST P-521 ECDH + CSPRNG SHA-512");
            sb.AppendLine("------------------------------------------------------------------------");
            string[] rows = (_stagedFormatted120LetterKey ?? "").Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < rows.Length; i++)
            {
                int startIdx = (i * 30) + 1;
                int endIdx = (i + 1) * 30;
                sb.AppendLine(string.Format(CultureInfo.InvariantCulture,
                    "Row {0} ({1:000}-{2:000}):        {3}",
                    i + 1, startIdx, endIdx, rows[i].Trim()));
            }
            sb.AppendLine("Letters Only (120 A-Z): " + rawLettersOnly);
            sb.AppendLine("------------------------------------------------------------------------");
            sb.AppendLine("IMPORTANT: Keep this recovery key offline in a secure physical or encrypted");
            sb.AppendLine("vault. You can load this .txt file directly on the WinSecurePC License +");
            sb.AppendLine("fail-safe key tab. WinSecurePC never stores this key in plaintext on disk.");
            sb.AppendLine("========================================================================");
            return sb.ToString();
        }

        private void OnSaveRecoveryKeyToTextFileClicked()
        {
            if (string.IsNullOrEmpty(_stagedFormatted120LetterKey))
            {
                StageNewInitialSuperAdminSecrets();
                if (string.IsNullOrEmpty(_stagedFormatted120LetterKey)) return;
            }

            SaveFileDialog sfd = new SaveFileDialog
            {
                Title = "Save 120-Letter Elliptic-Curve Super Admin Recovery Key",
                Filter = "Text Document (*.txt)|*.txt",
                FileName = "WinSecurePC-SuperAdmin-120Letter-RecoveryKey.txt"
            };
            if (sfd.ShowDialog(_hostWindow) == true)
            {
                string valErr;
                if (!InputSecurityGuard.TryValidateLocalExportFilePath(sfd.FileName, new string[] { ".txt" }, out valErr))
                {
                    _setupStatusText.Text = "Rejected file path: " + valErr;
                    _setupStatusText.Foreground = WidgetTheme.BrushCrimsonBright;
                    return;
                }
                if (File.Exists(sfd.FileName) && (File.GetAttributes(sfd.FileName) & FileAttributes.ReparsePoint) != 0)
                {
                    _setupStatusText.Text = "Refused overwrite of symlink/reparse point.";
                    _setupStatusText.Foreground = WidgetTheme.BrushCrimsonBright;
                    return;
                }
                File.WriteAllText(sfd.FileName, BuildRecoveryKeyExportCertificateText(), new UTF8Encoding(false));
                _setupStatusText.Text = "Saved recovery key to " + Path.GetFileName(sfd.FileName) + ".";
                _setupStatusText.Foreground = WidgetTheme.BrushEmerald;
            }
        }

        private void OnPrintRecoveryKeyClicked()
        {
            if (string.IsNullOrEmpty(_stagedFormatted120LetterKey))
            {
                StageNewInitialSuperAdminSecrets();
                if (string.IsNullOrEmpty(_stagedFormatted120LetterKey)) return;
            }

            try
            {
                PrintDialog pd = new PrintDialog();
                if (pd.ShowDialog() == true)
                {
                    FlowDocument doc = new FlowDocument(new Paragraph(new Run(BuildRecoveryKeyExportCertificateText())))
                    {
                        FontFamily = new FontFamily("Consolas"),
                        FontSize = 11.5,
                        PagePadding = new Thickness(48)
                    };
                    IDocumentPaginatorSource dps = doc;
                    pd.PrintDocument(dps.DocumentPaginator, "WinSecurePC Super Admin 120-Letter Recovery Key");
                    _setupStatusText.Text = "Printed 120-letter recovery key certificate.";
                    _setupStatusText.Foreground = WidgetTheme.BrushEmerald;
                }
            }
            catch (Exception ex)
            {
                _setupStatusText.Text = "Print error: " + ex.Message;
                _setupStatusText.Foreground = WidgetTheme.BrushCrimsonBright;
            }
        }

        private void OnCompleteInitialSetupClicked()
        {
            if (_sendIpc == null) return;
            string pw1 = _setupPassBox.Password ?? "";
            string pw2 = _setupPassConfirmBox.Password ?? "";
            if (!string.Equals(pw1, pw2, StringComparison.Ordinal))
            {
                _setupStatusText.Text = "New password and Confirm password do not match.";
                _setupStatusText.Foreground = WidgetTheme.BrushCrimsonBright;
                return;
            }

            IpcResponse r = _sendIpc(new IpcRequest
            {
                Command = "ACCOUNT_COMPLETE_INITIAL_SETUP",
                Key = (_setupUserBox.Text ?? "").Trim(),
                Value = pw1,
                BoolFlag = (_chkAcknowledgeKeySaved.IsChecked == true),
                Minutes = (_chkLinkWindowsSsoOnSetup.IsChecked == true) ? 1 : 0
            });
            _setupPassBox.Password = "";
            _setupPassConfirmBox.Password = "";

            if (r != null && r.Ok)
            {
                _stagedFormatted120LetterKey = "";
                _stagedMfaSecretHex = "";
                if (_onAuthenticated != null) _onAuthenticated(r.ExtraMeta, r.ActiveAccountContext);
            }
            else
            {
                _setupStatusText.Text = r != null ? r.Message : "Initial setup failed.";
                _setupStatusText.Foreground = WidgetTheme.BrushCrimsonBright;
            }
        }

        private Grid BuildSecondStepMfaVerificationView()
        {
            Grid root = new Grid();
            StackPanel sp = new StackPanel { Margin = new Thickness(4, 6, 4, 2) };

            sp.Children.Add(WidgetTheme.MakeSingleLineText(
                "STEP 2 OF 2  ·  MULTIFACTOR AUTHENTICATION",
                11.6,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono));

            _secondStepAccountHeadlineText = new TextBlock
            {
                Text = "Primary credentials verified. Enter your 6-digit verification code to continue.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.0,
                Foreground = WidgetTheme.BrushTextPrimary,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 5, 0, 8)
            };
            sp.Children.Add(_secondStepAccountHeadlineText);

            _secondStepMethodHintText = new TextBlock
            {
                Text = "Open Google Authenticator or Microsoft Authenticator and enter the 6-digit code below.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.8,
                Foreground = WidgetTheme.BrushTextSecondary,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 8)
            };
            sp.Children.Add(_secondStepMethodHintText);

            _secondStepDispatchButtonsRow = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                Margin = new Thickness(0, 0, 0, 10),
                Visibility = Visibility.Collapsed
            };

            _btnSecondStepSendEmailOtp = WidgetTheme.MakeTacticalButton(
                "✉ Send 6-Digit Email Code",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(11, 5, 11, 5));
            _btnSecondStepSendEmailOtp.Height = 32;
            _btnSecondStepSendEmailOtp.Margin = new Thickness(0, 0, 8, 0);
            _btnSecondStepSendEmailOtp.Click += delegate { OnSendSecondStepChannelOtpClicked("EMAIL"); };
            _secondStepDispatchButtonsRow.Children.Add(_btnSecondStepSendEmailOtp);

            _btnSecondStepSendPhoneOtp = WidgetTheme.MakeTacticalButton(
                "📱 Send 6-Digit SMS Code",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(11, 5, 11, 5));
            _btnSecondStepSendPhoneOtp.Height = 32;
            _btnSecondStepSendPhoneOtp.Click += delegate { OnSendSecondStepChannelOtpClicked("PHONE"); };
            _secondStepDispatchButtonsRow.Children.Add(_btnSecondStepSendPhoneOtp);
            sp.Children.Add(_secondStepDispatchButtonsRow);

            Grid cg = new Grid();
            cg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            cg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(130) });
            cg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            cg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock codeLbl = WidgetTheme.MakeSingleLineText(
                "6-Digit MFA Code:",
                11.0,
                FontWeights.Bold,
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.FontUi);
            codeLbl.VerticalAlignment = VerticalAlignment.Center;
            codeLbl.Margin = new Thickness(0, 0, 10, 0);
            SetColumn(codeLbl, 0);
            cg.Children.Add(codeLbl);

            _secondStepSixDigitBox = MakeStyledTextBox("", 10);
            _secondStepSixDigitBox.FontFamily = WidgetTheme.FontMono;
            _secondStepSixDigitBox.FontSize = 13.0;
            _secondStepSixDigitBox.FontWeight = FontWeights.Bold;
            _secondStepSixDigitBox.ToolTip = "Enter your 6-digit verification code";
            _secondStepSixDigitBox.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Enter) OnVerifySecondStepMfaClicked();
            };
            SetColumn(_secondStepSixDigitBox, 1);
            cg.Children.Add(_secondStepSixDigitBox);

            StackPanel actionRow = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
            Button btnBack = WidgetTheme.MakeTacticalButton(
                "← Back",
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.BrushCardAltBg,
                WidgetTheme.BrushBorder,
                new Thickness(10, 5, 10, 5));
            btnBack.Height = 33;
            btnBack.Margin = new Thickness(0, 0, 8, 0);
            btnBack.Click += delegate
            {
                _activeSecondStepMfaChallenge = null;
                _secondStepSixDigitBox.Text = "";
                _secondStepMfaPanel.Visibility = Visibility.Collapsed;
                _signInAndRecoveryPanel.Visibility = Visibility.Visible;
                NotifyLayoutSizeChanged();
            };
            actionRow.Children.Add(btnBack);

            Button btnVerify = WidgetTheme.MakeTacticalButton(
                "✓ Verify MFA & Sign In",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(13, 5, 13, 5));
            btnVerify.Height = 33;
            btnVerify.Click += delegate { OnVerifySecondStepMfaClicked(); };
            actionRow.Children.Add(btnVerify);
            SetColumn(actionRow, 3);
            cg.Children.Add(actionRow);
            sp.Children.Add(cg);

            _secondStepStatusText = new TextBlock
            {
                Text = "",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.6,
                Foreground = WidgetTheme.BrushCyan,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(2, 8, 2, 0)
            };
            sp.Children.Add(_secondStepStatusText);

            root.Children.Add(sp);
            return root;
        }

        public void EnterSecondStepMfaVerification(SecondStepMfaChallengeDto challenge, string initialNotice)
        {
            if (challenge == null) return;
            _activeSecondStepMfaChallenge = challenge;
            _activeFirstLoginMfaChallenge = null;
            _firstInstallSetupPanel.Visibility = Visibility.Collapsed;
            _signInAndRecoveryPanel.Visibility = Visibility.Collapsed;
            _firstLoginMfaSetupPanel.Visibility = Visibility.Collapsed;
            _secondStepMfaPanel.Visibility = Visibility.Visible;
            _secondStepSixDigitBox.Text = "";

            _secondStepAccountHeadlineText.Text =
                "Primary credentials verified for '" + challenge.Username + "' (" + challenge.Role + "). " +
                "Verify your 6-digit MFA code to unlock WinSecurePC.";

            StringBuilder hintSb = new StringBuilder();
            if (challenge.AuthenticatorAvailable)
            {
                hintSb.Append("• Google / Microsoft Authenticator: enter the 6-digit code from your app.");
            }
            if (challenge.EmailChannelAvailable)
            {
                if (hintSb.Length > 0) hintSb.Append('\n');
                hintSb.Append("• Verified Email (" + challenge.MaskedEmail + "): click below to send a 6-digit code.");
            }
            if (challenge.PhoneChannelAvailable)
            {
                if (hintSb.Length > 0) hintSb.Append('\n');
                hintSb.Append("• Verified Phone (" + challenge.MaskedPhone + "): click below to send a 6-digit SMS code.");
            }
            if (hintSb.Length == 0)
            {
                hintSb.Append("Enter the 6-digit verification code from your configured MFA method.");
            }
            _secondStepMethodHintText.Text = hintSb.ToString();

            _btnSecondStepSendEmailOtp.Visibility = challenge.EmailChannelAvailable ? Visibility.Visible : Visibility.Collapsed;
            if (challenge.EmailChannelAvailable && !string.IsNullOrEmpty(challenge.MaskedEmail))
            {
                _btnSecondStepSendEmailOtp.Content = "✉ Email Code (" + challenge.MaskedEmail + ")";
            }

            _btnSecondStepSendPhoneOtp.Visibility = challenge.PhoneChannelAvailable ? Visibility.Visible : Visibility.Collapsed;
            if (challenge.PhoneChannelAvailable && !string.IsNullOrEmpty(challenge.MaskedPhone))
            {
                _btnSecondStepSendPhoneOtp.Content = "📱 SMS Code (" + challenge.MaskedPhone + ")";
            }

            _secondStepDispatchButtonsRow.Visibility = (challenge.EmailChannelAvailable || challenge.PhoneChannelAvailable)
                ? Visibility.Visible
                : Visibility.Collapsed;

            _secondStepStatusText.Text = initialNotice ?? "";
            _secondStepStatusText.Foreground = WidgetTheme.BrushCyan;
            NotifyLayoutSizeChanged();
            _secondStepSixDigitBox.Focus();
        }

        private void OnSendSecondStepChannelOtpClicked(string channel)
        {
            if (_sendIpc == null || _activeSecondStepMfaChallenge == null) return;
            IpcResponse r = _sendIpc(new IpcRequest
            {
                Command = "ACCOUNT_SEND_MFA_CHANNEL_CODE",
                Key = _activeSecondStepMfaChallenge.ChallengeTicket,
                BoolFlag = false,
                Extra = channel
            });
            if (r != null)
            {
                _secondStepStatusText.Text = r.Message;
                _secondStepStatusText.Foreground = r.Ok ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCrimsonBright;
                NotifyLayoutSizeChanged();
            }
        }

        private void OnVerifySecondStepMfaClicked()
        {
            if (_sendIpc == null || _activeSecondStepMfaChallenge == null) return;
            IpcResponse r = _sendIpc(new IpcRequest
            {
                Command = "ACCOUNT_VERIFY_SECOND_STEP_MFA",
                Key = _activeSecondStepMfaChallenge.ChallengeTicket,
                Extra = (_secondStepSixDigitBox.Text ?? "").Trim(),
                BoolFlag = true
            });
            _secondStepSixDigitBox.Text = "";
            if (r != null && r.Ok)
            {
                _activeSecondStepMfaChallenge = null;
                _secondStepMfaPanel.Visibility = Visibility.Collapsed;
                _signInAndRecoveryPanel.Visibility = Visibility.Visible;
                ClearAuthStatusNotification();
                if (_onAuthenticated != null) _onAuthenticated(r.ExtraMeta, r.ActiveAccountContext);
            }
            else
            {
                _secondStepStatusText.Text = r != null ? r.Message : "MFA verification failed.";
                _secondStepStatusText.Foreground = WidgetTheme.BrushCrimsonBright;
                NotifyLayoutSizeChanged();
            }
        }

        private Grid BuildFirstLoginMandatoryMfaSetupView()
        {
            Grid root = new Grid();
            StackPanel sp = new StackPanel { Margin = new Thickness(4, 6, 4, 2) };

            sp.Children.Add(WidgetTheme.MakeSingleLineText(
                "MANDATORY FIRST-LOGIN MFA SETUP",
                11.6,
                FontWeights.Bold,
                WidgetTheme.BrushAmberBright,
                WidgetTheme.FontMono));

            _firstLoginMfaHeadlineText = new TextBlock
            {
                Text = "MFA is enabled for your account. Verify one MFA method below to complete first login.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.9,
                Foreground = WidgetTheme.BrushTextSecondary,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 4, 0, 10)
            };
            sp.Children.Add(_firstLoginMfaHeadlineText);

            StackPanel methodTabs = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 10) };
            _btnMethodTotp = WidgetTheme.MakeTacticalButton("📱 Authenticator App", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(10, 5, 10, 5));
            _btnMethodTotp.Height = 33;
            _btnMethodTotp.Margin = new Thickness(0, 0, 6, 0);
            _btnMethodTotp.Click += delegate { SelectFirstLoginMfaChannel("TOTP"); };
            methodTabs.Children.Add(_btnMethodTotp);

            _btnMethodEmail = WidgetTheme.MakeTacticalButton("✉ Verified Email", WidgetTheme.BrushTextSecondary, Brushes.Transparent, Brushes.Transparent, new Thickness(10, 5, 10, 5));
            _btnMethodEmail.Height = 33;
            _btnMethodEmail.Margin = new Thickness(0, 0, 6, 0);
            _btnMethodEmail.Click += delegate { SelectFirstLoginMfaChannel("EMAIL"); };
            methodTabs.Children.Add(_btnMethodEmail);

            _btnMethodPhone = WidgetTheme.MakeTacticalButton("📞 Verified Phone", WidgetTheme.BrushTextSecondary, Brushes.Transparent, Brushes.Transparent, new Thickness(10, 5, 10, 5));
            _btnMethodPhone.Height = 33;
            _btnMethodPhone.Click += delegate { SelectFirstLoginMfaChannel("PHONE"); };
            methodTabs.Children.Add(_btnMethodPhone);
            sp.Children.Add(methodTabs);

            _firstLoginTotpQrPanel = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            _firstLoginTotpQrPanel.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            _firstLoginTotpQrPanel.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            Border qrBox = new Border
            {
                Background = Brushes.White,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(1.5),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(5),
                Margin = new Thickness(0, 0, 12, 0),
                VerticalAlignment = VerticalAlignment.Top
            };
            _firstLoginQrImage = new Image
            {
                Width = 132,
                Height = 132,
                Stretch = Stretch.Uniform
            };
            RenderOptions.SetBitmapScalingMode(_firstLoginQrImage, BitmapScalingMode.NearestNeighbor);
            qrBox.Child = _firstLoginQrImage;
            SetColumn(qrBox, 0);
            _firstLoginTotpQrPanel.Children.Add(qrBox);

            StackPanel qrGuide = new StackPanel();
            qrGuide.Children.Add(new TextBlock
            {
                Text = "1. Open Microsoft or Google Authenticator.\n2. Scan this QR code (or enter the Base32 key below).\n3. Enter the 6-digit code below to sign in.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.7,
                Foreground = WidgetTheme.BrushTextPrimary,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 8)
            });
            qrGuide.Children.Add(WidgetTheme.MakeSingleLineText("Manual Base32 Key:", 10.0, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi));
            _firstLoginBase32Box = MakeStyledTextBox("", 128);
            _firstLoginBase32Box.IsReadOnly = true;
            _firstLoginBase32Box.FontFamily = WidgetTheme.FontMono;
            _firstLoginBase32Box.Foreground = WidgetTheme.BrushEmerald;
            _firstLoginBase32Box.Margin = new Thickness(0, 3, 0, 0);
            qrGuide.Children.Add(_firstLoginBase32Box);
            SetColumn(qrGuide, 1);
            _firstLoginTotpQrPanel.Children.Add(qrGuide);
            sp.Children.Add(_firstLoginTotpQrPanel);

            _firstLoginRemoteChannelPanel = new StackPanel { Visibility = Visibility.Collapsed, Margin = new Thickness(0, 0, 0, 10) };
            _firstLoginRemoteDestText = new TextBlock
            {
                Text = "Verified channel ready.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.9,
                Foreground = WidgetTheme.BrushTextPrimary,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 8)
            };
            _firstLoginRemoteChannelPanel.Children.Add(_firstLoginRemoteDestText);
            _btnFirstLoginSendCode = WidgetTheme.MakeTacticalButton(
                "Send 6-Digit Verification Code",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(12, 5, 12, 5));
            _btnFirstLoginSendCode.Height = 32;
            _btnFirstLoginSendCode.HorizontalAlignment = HorizontalAlignment.Left;
            _btnFirstLoginSendCode.Click += delegate { OnSendFirstLoginChannelOtpClicked(); };
            _firstLoginRemoteChannelPanel.Children.Add(_btnFirstLoginSendCode);
            sp.Children.Add(_firstLoginRemoteChannelPanel);

            Grid vg = new Grid();
            vg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            vg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(125) });
            vg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            vg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock codeLbl = WidgetTheme.MakeSingleLineText("6-Digit Code:", 10.9, FontWeights.Bold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi);
            codeLbl.VerticalAlignment = VerticalAlignment.Center;
            codeLbl.Margin = new Thickness(0, 0, 10, 0);
            SetColumn(codeLbl, 0);
            vg.Children.Add(codeLbl);

            _firstLoginSixDigitBox = MakeStyledTextBox("", 10);
            _firstLoginSixDigitBox.FontFamily = WidgetTheme.FontMono;
            _firstLoginSixDigitBox.FontWeight = FontWeights.Bold;
            _firstLoginSixDigitBox.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Enter) OnCompleteFirstLoginMfaClicked();
            };
            SetColumn(_firstLoginSixDigitBox, 1);
            vg.Children.Add(_firstLoginSixDigitBox);

            StackPanel actionBtns = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
            Button btnBack = WidgetTheme.MakeTacticalButton("← Back", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 5, 10, 5));
            btnBack.Height = 32;
            btnBack.Margin = new Thickness(0, 0, 8, 0);
            btnBack.Click += delegate
            {
                _activeFirstLoginMfaChallenge = null;
                _firstLoginSixDigitBox.Text = "";
                _firstLoginMfaSetupPanel.Visibility = Visibility.Collapsed;
                _signInAndRecoveryPanel.Visibility = Visibility.Visible;
                NotifyLayoutSizeChanged();
            };
            actionBtns.Children.Add(btnBack);

            Button btnCompleteMfa = WidgetTheme.MakeTacticalButton(
                "✓ Verify MFA & Sign In",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(12, 5, 12, 5));
            btnCompleteMfa.Height = 32;
            btnCompleteMfa.Click += delegate { OnCompleteFirstLoginMfaClicked(); };
            actionBtns.Children.Add(btnCompleteMfa);
            SetColumn(actionBtns, 3);
            vg.Children.Add(actionBtns);
            sp.Children.Add(vg);

            _firstLoginMfaStatusText = new TextBlock
            {
                Text = "",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.6,
                Foreground = WidgetTheme.BrushAmberBright,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(2, 8, 2, 0)
            };
            sp.Children.Add(_firstLoginMfaStatusText);

            root.Children.Add(sp);
            return root;
        }

        public void EnterFirstLoginMandatoryMfaSetup(FirstLoginMfaEnrollmentChallengeDto challenge, string initialNotice)
        {
            if (challenge == null) return;
            _activeFirstLoginMfaChallenge = challenge;
            _activeSecondStepMfaChallenge = null;
            _firstInstallSetupPanel.Visibility = Visibility.Collapsed;
            _signInAndRecoveryPanel.Visibility = Visibility.Collapsed;
            if (_secondStepMfaPanel != null) _secondStepMfaPanel.Visibility = Visibility.Collapsed;
            _firstLoginMfaSetupPanel.Visibility = Visibility.Visible;
            _firstLoginSixDigitBox.Text = "";

            _firstLoginMfaHeadlineText.Text =
                "MFA is required for account '" + challenge.Username + "' (" + challenge.Role + "). " +
                "Verify one MFA method below before logging in.";

            _firstLoginBase32Box.Text = challenge.AuthenticatorBase32Secret ?? "";
            if (!string.IsNullOrEmpty(challenge.AuthenticatorOtpAuthUri))
            {
                try
                {
                    bool[,] matrix = TotpQrCodeGenerator.EncodeQrMatrix(challenge.AuthenticatorOtpAuthUri);
                    _firstLoginQrImage.Source = AuthenticatorMfaQrEnrollmentCard.RenderQrBitmapSource(matrix, 4, 3);
                }
                catch { }
            }

            _btnMethodEmail.IsEnabled = challenge.EmailChannelAvailable;
            _btnMethodEmail.Opacity = challenge.EmailChannelAvailable ? 1.0 : 0.45;
            _btnMethodEmail.ToolTip = challenge.EmailChannelAvailable
                ? ("Verified Email ready: " + challenge.MaskedEmail)
                : ("Unavailable — Email must be verified on this account first (" + challenge.MaskedEmail + ")");

            _btnMethodPhone.IsEnabled = challenge.PhoneChannelAvailable;
            _btnMethodPhone.Opacity = challenge.PhoneChannelAvailable ? 1.0 : 0.45;
            _btnMethodPhone.ToolTip = challenge.PhoneChannelAvailable
                ? ("Verified Phone ready: " + challenge.MaskedPhone)
                : ("Unavailable — Phone must be verified on this account first (" + challenge.MaskedPhone + ")");

            SelectFirstLoginMfaChannel("TOTP");
            _firstLoginMfaStatusText.Text = initialNotice ?? "";
            _firstLoginMfaStatusText.Foreground = WidgetTheme.BrushAmberBright;
            NotifyLayoutSizeChanged();
        }

        private void SelectFirstLoginMfaChannel(string channel)
        {
            string norm = (channel ?? "TOTP").ToUpperInvariant();
            if (norm == "EMAIL" && (_activeFirstLoginMfaChallenge == null || !_activeFirstLoginMfaChallenge.EmailChannelAvailable))
            {
                norm = "TOTP";
            }
            if (norm == "PHONE" && (_activeFirstLoginMfaChallenge == null || !_activeFirstLoginMfaChallenge.PhoneChannelAvailable))
            {
                norm = "TOTP";
            }
            _selectedFirstLoginMfaChannel = norm;

            Button[] btns = new Button[] { _btnMethodTotp, _btnMethodEmail, _btnMethodPhone };
            string[] codes = new string[] { "TOTP", "EMAIL", "PHONE" };
            for (int i = 0; i < btns.Length; i++)
            {
                bool act = (codes[i] == norm);
                btns[i].Foreground = act ? WidgetTheme.BrushCyan : WidgetTheme.BrushTextSecondary;
                btns[i].Background = act ? WidgetTheme.BrushCyanDim : Brushes.Transparent;
                btns[i].BorderBrush = act ? WidgetTheme.BrushCyan : Brushes.Transparent;
                btns[i].BorderThickness = new Thickness(0, 0, 0, 2.5);
                btns[i].FontWeight = act ? FontWeights.Bold : FontWeights.SemiBold;
            }

            bool isTotp = (norm == "TOTP");
            _firstLoginTotpQrPanel.Visibility = isTotp ? Visibility.Visible : Visibility.Collapsed;
            _firstLoginRemoteChannelPanel.Visibility = isTotp ? Visibility.Collapsed : Visibility.Visible;
            if (!isTotp && _activeFirstLoginMfaChallenge != null)
            {
                if (norm == "EMAIL")
                {
                    _firstLoginRemoteDestText.Text = "Verified Email: " + _activeFirstLoginMfaChallenge.MaskedEmail + " — send a 6-digit code to complete MFA setup.";
                    _btnFirstLoginSendCode.Content = "✉ Send 6-Digit Email Code";
                }
                else
                {
                    _firstLoginRemoteDestText.Text = "Verified Phone: " + _activeFirstLoginMfaChallenge.MaskedPhone + " — send a 6-digit SMS code to complete MFA setup.";
                    _btnFirstLoginSendCode.Content = "📱 Send 6-Digit Phone Code";
                }
            }
            NotifyLayoutSizeChanged();
        }

        private void OnSendFirstLoginChannelOtpClicked()
        {
            if (_sendIpc == null || _activeFirstLoginMfaChallenge == null) return;
            IpcResponse r = _sendIpc(new IpcRequest
            {
                Command = "ACCOUNT_SEND_MFA_CHANNEL_CODE",
                Key = _activeFirstLoginMfaChallenge.EnrollmentTicket,
                BoolFlag = true,
                Extra = _selectedFirstLoginMfaChannel
            });
            if (r != null)
            {
                _firstLoginMfaStatusText.Text = r.Message;
                _firstLoginMfaStatusText.Foreground = r.Ok ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCrimsonBright;
                NotifyLayoutSizeChanged();
            }
        }

        private void OnCompleteFirstLoginMfaClicked()
        {
            if (_sendIpc == null || _activeFirstLoginMfaChallenge == null) return;
            IpcResponse r = _sendIpc(new IpcRequest
            {
                Command = "ACCOUNT_COMPLETE_FIRST_LOGIN_MFA",
                Key = _activeFirstLoginMfaChallenge.EnrollmentTicket,
                DirFilter = _selectedFirstLoginMfaChannel,
                Extra = (_firstLoginSixDigitBox.Text ?? "").Trim(),
                BoolFlag = true
            });
            if (r != null && r.Ok)
            {
                _activeFirstLoginMfaChallenge = null;
                _firstLoginSixDigitBox.Text = "";
                _firstLoginMfaSetupPanel.Visibility = Visibility.Collapsed;
                _signInAndRecoveryPanel.Visibility = Visibility.Visible;
                ClearAuthStatusNotification();
                if (_onAuthenticated != null) _onAuthenticated(r.ExtraMeta, r.ActiveAccountContext);
            }
            else
            {
                _firstLoginMfaStatusText.Text = r != null ? r.Message : "MFA verification failed.";
                _firstLoginMfaStatusText.Foreground = WidgetTheme.BrushCrimsonBright;
                NotifyLayoutSizeChanged();
            }
        }

        // ============================================================================================
        // VERIFICATION & INSPECTION PROPERTIES (Suites 63, 64 & 72)
        // ============================================================================================
        public bool IsStep1MfaFieldPresentForVerify
        {
            get { return false; }
        }

        public bool IsFirstLoginMfaSetupVisibleForVerify
        {
            get { return _firstLoginMfaSetupPanel != null && _firstLoginMfaSetupPanel.Visibility == Visibility.Visible; }
        }

        public bool IsSecondStepMfaVisibleForVerify
        {
            get { return _secondStepMfaPanel != null && _secondStepMfaPanel.Visibility == Visibility.Visible; }
        }

        public FirstLoginMfaEnrollmentChallengeDto ActiveFirstLoginMfaChallengeForVerify
        {
            get { return _activeFirstLoginMfaChallenge; }
        }

        public SecondStepMfaChallengeDto ActiveSecondStepMfaChallengeForVerify
        {
            get { return _activeSecondStepMfaChallenge; }
        }

        public int ActiveAuthTabIndexForVerify
        {
            get { return _activeAuthTabIndex; }
        }

        public bool IsAuthDropdownExpandedForVerify
        {
            get { return _dropdownDrawerBorder != null && _dropdownDrawerBorder.Visibility == Visibility.Visible && _activeAuthTabIndex >= 0; }
        }

        public string[] AuthTabTitlesForVerify
        {
            get
            {
                string[] copy = new string[AuthTabTitles.Length];
                Array.Copy(AuthTabTitles, copy, AuthTabTitles.Length);
                return copy;
            }
        }

        public bool IsAboutBannerLoadedForVerify
        {
            get { return _aboutBannerImage != null && _aboutBannerImage.Source != null; }
        }

        public Button BannerCloseButtonForVerify
        {
            get { return _bannerCloseBtn; }
        }

        public Button WindowsLoginPasswordButtonForVerify
        {
            get { return _btnWindowsLoginPassword; }
        }

        public Button WindowsHelloPinButtonForVerify
        {
            get { return _btnWindowsHelloPin; }
        }

        public Border Shell3dFrameForVerify
        {
            get { return _shell3dFrame; }
        }

        public bool IsAuthStatusNotificationVisibleForVerify
        {
            get { return _authStatusBanner != null && _authStatusBanner.Visibility == Visibility.Visible; }
        }

        public string AuthStatusNotificationTextForVerify
        {
            get { return _authStatusText != null ? (_authStatusText.Text ?? "") : ""; }
        }

        public void SubmitLocalSignInForVerify(string username, string password, string mfaCodeOptional)
        {
            _loginUserBox.Text = username ?? "";
            _loginPassBox.Password = password ?? "";
            OnLocalPasswordSignInClicked();
            if (!string.IsNullOrWhiteSpace(mfaCodeOptional) && IsSecondStepMfaVisibleForVerify)
            {
                VerifySecondStepMfaForVerify(mfaCodeOptional);
            }
        }

        public void SubmitWindowsLoginPasswordSsoForVerify(string windowsUser, string windowsDomain, string windowsPassword)
        {
            if (_sendIpc == null) return;
            IpcResponse r = _sendIpc(new IpcRequest
            {
                Command = "ACCOUNT_SIGN_IN_WINDOWS_SSO",
                Key = (_loginUserBox.Text ?? "").Trim(),
                DomainFilter = "REQUIRE_WINDOWS_PASSWORD",
                Extra = "",
                BoolFlag = true,
                AdminUser = windowsUser ?? "",
                AdminDomain = windowsDomain ?? "",
                AdminPassword = windowsPassword ?? ""
            });
            HandlePrimarySignInResponse(r, "Windows Login Password verification failed.");
        }

        public void SubmitWindowsHelloPinSsoForVerify(uint credUiPackage, string credUiBufferBase64)
        {
            if (_sendIpc == null) return;
            IpcResponse r = _sendIpc(new IpcRequest
            {
                Command = "ACCOUNT_SIGN_IN_WINDOWS_SSO",
                Key = (_loginUserBox.Text ?? "").Trim(),
                DomainFilter = "REQUIRE_WINDOWS_HELLO_PIN",
                Extra = "",
                BoolFlag = true,
                CredUiPackage = credUiPackage,
                CredUiBufferBase64 = credUiBufferBase64 ?? ""
            });
            HandlePrimarySignInResponse(r, "Windows Hello PIN verification failed.");
        }

        public void VerifySecondStepMfaForVerify(string sixDigitCode)
        {
            _secondStepSixDigitBox.Text = sixDigitCode ?? "";
            OnVerifySecondStepMfaClicked();
        }

        public void CompleteFirstLoginMfaForVerify(string channel, string sixDigitCode)
        {
            SelectFirstLoginMfaChannel(channel);
            _firstLoginSixDigitBox.Text = sixDigitCode ?? "";
            OnCompleteFirstLoginMfaClicked();
        }

        private void HandlePrimarySignInResponse(IpcResponse r, string defaultFailureMsg)
        {
            if (r != null && r.Ok)
            {
                ClearAuthStatusNotification();
                ResetTransientMfaChallenges();
                if (_onAuthenticated != null) _onAuthenticated(r.ExtraMeta, r.ActiveAccountContext);
            }
            else if (r != null && r.SecondStepMfaChallenge != null && r.SecondStepMfaChallenge.RequiresSecondStepMfa)
            {
                ClearAuthStatusNotification();
                EnterSecondStepMfaVerification(r.SecondStepMfaChallenge, r.Message);
            }
            else if (r != null && r.FirstLoginMfaChallenge != null && r.FirstLoginMfaChallenge.RequiresFirstLoginSetup)
            {
                ClearAuthStatusNotification();
                EnterFirstLoginMandatoryMfaSetup(r.FirstLoginMfaChallenge, r.Message);
            }
            else
            {
                SetAuthStatusNotification(r != null ? r.Message : defaultFailureMsg, WidgetTheme.BrushCrimsonBright);
            }
        }

        private void OnLocalPasswordSignInClicked()
        {
            if (_sendIpc == null) return;
            IpcResponse r = _sendIpc(new IpcRequest
            {
                Command = "ACCOUNT_SIGN_IN",
                Key = (_loginUserBox.Text ?? "").Trim(),
                Value = _loginPassBox.Password ?? "",
                Extra = "",
                BoolFlag = true
            });
            _loginPassBox.Password = "";
            HandlePrimarySignInResponse(r, "Sign-in failed.");
        }

        private void OnWindowsLoginPasswordSsoClicked()
        {
            if (_sendIpc == null) return;
            IntPtr hwnd = _hostWindow != null ? new WindowInteropHelper(_hostWindow).Handle : IntPtr.Zero;
            uint pkg;
            string b64, unpU, unpD, unpP, promptErr;
            bool wasCancelled;
            if (!AdminPrivilegeGuard.PromptWindowsLoginPasswordForOsSso(
                hwnd,
                "Enter your Windows Login Password to sign in to WinSecurePC",
                out pkg, out b64, out unpU, out unpD, out unpP, out wasCancelled, out promptErr))
            {
                if (!wasCancelled && !string.IsNullOrEmpty(promptErr))
                {
                    SetAuthStatusNotification(promptErr, WidgetTheme.BrushAmberBright);
                }
                return;
            }

            IpcResponse r = _sendIpc(new IpcRequest
            {
                Command = "ACCOUNT_SIGN_IN_WINDOWS_SSO",
                Key = (_loginUserBox.Text ?? "").Trim(),
                DomainFilter = "REQUIRE_WINDOWS_PASSWORD",
                Extra = "",
                BoolFlag = true,
                CredUiPackage = pkg,
                CredUiBufferBase64 = b64,
                AdminUser = unpU,
                AdminDomain = unpD,
                AdminPassword = unpP
            });
            HandlePrimarySignInResponse(r, "Windows Login Password verification failed.");
        }

        private void OnWindowsHelloPinSsoClicked()
        {
            if (_sendIpc == null) return;
            IntPtr hwnd = _hostWindow != null ? new WindowInteropHelper(_hostWindow).Handle : IntPtr.Zero;
            uint pkg;
            string b64, unpU, unpD, unpP, promptErr;
            if (!AdminPrivilegeGuard.PromptWindowsSecurityForOsSso(
                hwnd,
                "Enter your Windows Hello PIN to sign in to WinSecurePC",
                out pkg, out b64, out unpU, out unpD, out unpP, out promptErr))
            {
                if (!string.IsNullOrEmpty(promptErr) &&
                    promptErr.IndexOf("cancelled", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    SetAuthStatusNotification(promptErr, WidgetTheme.BrushAmberBright);
                }
                return;
            }

            IpcResponse r = _sendIpc(new IpcRequest
            {
                Command = "ACCOUNT_SIGN_IN_WINDOWS_SSO",
                Key = (_loginUserBox.Text ?? "").Trim(),
                DomainFilter = "REQUIRE_WINDOWS_HELLO_PIN",
                Extra = "",
                BoolFlag = true,
                CredUiPackage = pkg,
                CredUiBufferBase64 = b64,
                AdminUser = unpU,
                AdminDomain = unpD,
                AdminPassword = unpP
            });
            HandlePrimarySignInResponse(r, "Windows Hello PIN verification failed.");
        }

        private void OnRequestRecoveryTokenClicked()
        {
            if (_sendIpc == null) return;
            string ch = (_recChannelCombo.SelectedIndex == 1) ? "DISCORD" : "EMAIL";
            IpcResponse r = _sendIpc(new IpcRequest
            {
                Command = "ACCOUNT_REQUEST_RECOVERY_TOKEN",
                Key = (_recAccountBox.Text ?? "").Trim(),
                Extra = ch
            });
            if (r != null)
            {
                SetAuthStatusNotification(r.Message, r.Ok ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCrimsonBright);
            }
        }

        private void OnRedeemRecoveryTokenClicked()
        {
            if (_sendIpc == null) return;
            IpcResponse r = _sendIpc(new IpcRequest
            {
                Command = "ACCOUNT_REDEEM_RECOVERY_TOKEN",
                Key = (_recAccountBox.Text ?? "").Trim(),
                Extra = (_recTokenBox.Text ?? "").Trim(),
                Value = _recNewPassBox.Password ?? ""
            });
            _recNewPassBox.Password = "";
            if (r != null)
            {
                SetAuthStatusNotification(r.Message, r.Ok ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCrimsonBright);
                if (r.Ok)
                {
                    _recTokenBox.Text = "";
                    _loginUserBox.Text = (_recAccountBox.Text ?? "").Trim();
                    SelectAuthTab(0);
                }
            }
        }

        private void UpdateEmergencyRecoveryKeyCounterBadge()
        {
            if (_emgKeyLetterCounterText == null || _emg120LetterEcKeyBox == null) return;
            string raw = _emg120LetterEcKeyBox.Text ?? "";
            string extracted4Row;
            string norm120;
            if (PqcIsolatedDatabaseVault.TryExtract120LetterRecoveryKeyFromCertificateOrInput(raw, out extracted4Row, out norm120))
            {
                _emgKeyLetterCounterText.Text = "120 / 120 letters ✓";
                _emgKeyLetterCounterText.Foreground = WidgetTheme.BrushEmerald;
                return;
            }

            bool hasInvalid;
            int letters = PqcIsolatedDatabaseVault.CountRecoveryKeyLetters(raw, out hasInvalid);
            if (letters == 0 && !hasInvalid)
            {
                _emgKeyLetterCounterText.Text = "0 / 120 letters (A–Z)";
                _emgKeyLetterCounterText.Foreground = WidgetTheme.BrushTextSecondary;
            }
            else if (hasInvalid || letters > PqcIsolatedDatabaseVault.SuperAdminRecoveryKeyLetterCount)
            {
                _emgKeyLetterCounterText.Text = letters + " / 120 (A–Z only)";
                _emgKeyLetterCounterText.Foreground = WidgetTheme.BrushCrimsonBright;
            }
            else
            {
                _emgKeyLetterCounterText.Text = letters + " / 120 letters";
                _emgKeyLetterCounterText.Foreground = WidgetTheme.BrushAmberBright;
            }
        }

        private void OnLoadRecoveryKeyFromTextFileClicked()
        {
            OpenFileDialog ofd = new OpenFileDialog
            {
                Title = "Load 120-Letter Super Admin Fail-Safe Key (.txt)",
                Filter = "Text Document (*.txt)|*.txt",
                CheckFileExists = true
            };
            if (ofd.ShowDialog(_hostWindow) == true)
            {
                string formatted4Row;
                string normalized120;
                string err;
                if (!PqcIsolatedDatabaseVault.TryLoad120LetterRecoveryKeyFromSafeLocalFile(
                    ofd.FileName, out formatted4Row, out normalized120, out err))
                {
                    SetAuthStatusNotification(err ?? "Failed to load 120-letter recovery key file.", WidgetTheme.BrushCrimsonBright);
                    return;
                }
                _emg120LetterEcKeyBox.Text = formatted4Row;
                UpdateEmergencyRecoveryKeyCounterBadge();
                SetAuthStatusNotification("Loaded 120-letter key from " + Path.GetFileName(ofd.FileName) + " (120 / 120 letters verified).", WidgetTheme.BrushEmerald);
            }
        }

        private void OnEmergencyLicenseRecoveryClicked()
        {
            if (_sendIpc == null) return;
            IpcResponse r = _sendIpc(new IpcRequest
            {
                Command = "ACCOUNT_EMERGENCY_LICENSE_RECOVERY",
                Key = (_emgTargetUserBox.Text ?? "").Trim(),
                DomainFilter = (_emgCustomerIdBox.Text ?? "").Trim(),
                Value = (_emgLicenseKeyBox.Text ?? "").Trim(),
                Extra = (_emg120LetterEcKeyBox.Text ?? "").Trim(),
                AdminPassword = _emgNewPassBox.Password ?? ""
            });
            _emgNewPassBox.Password = "";
            if (r != null)
            {
                SetAuthStatusNotification(r.Message, r.Ok ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCrimsonBright);
                if (r.Ok)
                {
                    _emg120LetterEcKeyBox.Text = "";
                    _emgLicenseKeyBox.Text = "";
                    _loginUserBox.Text = (_emgTargetUserBox.Text ?? "").Trim();
                    SelectAuthTab(0);
                }
            }
        }

        private static void AddFormLabel(Grid g, int row, string text)
        {
            TextBlock tb = WidgetTheme.MakeSingleLineText(text, 10.8, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            tb.VerticalAlignment = VerticalAlignment.Center;
            tb.Margin = new Thickness(0, 0, 10, row == g.RowDefinitions.Count - 1 ? 0 : 7);
            SetRow(tb, row);
            SetColumn(tb, 0);
            g.Children.Add(tb);
        }

        private static TextBox MakeStyledTextBox(string initial, int maxLen)
        {
            TextBox tb = new TextBox
            {
                Text = initial ?? "",
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 5, 8, 5),
                FontSize = 11.4,
                Height = 32,
                VerticalContentAlignment = VerticalAlignment.Center
            };
            WidgetTheme.HardenTextInput(tb, maxLen);
            return tb;
        }

        private static PasswordBox MakeStyledPasswordBox()
        {
            return new PasswordBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 5, 8, 5),
                FontSize = 11.4,
                Height = 32,
                VerticalContentAlignment = VerticalAlignment.Center
            };
        }
    }
}
