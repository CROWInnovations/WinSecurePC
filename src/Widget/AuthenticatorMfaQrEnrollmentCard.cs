using System;
using System.Globalization;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    /// <summary>
    /// Sleek optional Multifactor Authentication (RFC 6238 TOTP) enrollment &amp; management card for Settings.
    /// Renders a razor-sharp pixel-snapped ISO/IEC 18004 QR Code (otpauth://totp/...) compatible natively offline
    /// with Microsoft Authenticator and Google Authenticator, requiring one live 6-digit verification code from the
    /// mobile app before activating MFA so an unscanned key can never lock out an account.
    /// </summary>
    public sealed class AuthenticatorMfaQrEnrollmentCard : Border
    {
        private readonly Window _ownerWindow;
        private readonly Func<IpcRequest, IpcResponse> _sendIpc;
        private readonly Action<ActiveAccountContextDto> _onContextUpdated;

        private Border _statusPillBorder;
        private TextBlock _statusPillText;
        private Grid _qrStagePanel;
        private Image _qrImage;
        private TextBox _manualBase32Box;
        private TextBox _verifySixDigitBox;
        private PasswordBox _reauthPasswordBox;
        private Button _btnGenerateQr;
        private Button _btnConfirmEnable;
        private Button _btnDisableMfa;
        private TextBlock _feedbackText;
        private bool _isCurrentlyEnabled;

        public AuthenticatorMfaQrEnrollmentCard(
            Window ownerWindow,
            Func<IpcRequest, IpcResponse> sendIpc,
            Action<ActiveAccountContextDto> onContextUpdated)
        {
            _ownerWindow = ownerWindow;
            _sendIpc = sendIpc;
            _onContextUpdated = onContextUpdated;

            Background = WidgetTheme.BrushCardBg;
            BorderBrush = WidgetTheme.BrushBorderBright;
            BorderThickness = new Thickness(1);
            CornerRadius = new CornerRadius(6);
            Padding = new Thickness(12, 9, 12, 9);

            BuildLayout();
        }

        private void BuildLayout()
        {
            StackPanel root = new StackPanel();

            // Header Row: Title + Live Status Badge + Action Buttons
            Grid hdr = new Grid();
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock title = WidgetTheme.MakeSingleLineText(
                "OPTIONAL AUTHENTICATOR APP MFA (MICROSOFT / GOOGLE AUTHENTICATOR)",
                10.6,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            title.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(title, 0);
            hdr.Children.Add(title);

            _statusPillText = WidgetTheme.MakeSingleLineText(
                "OPTIONAL · OFF",
                9.6,
                FontWeights.Bold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            _statusPillBorder = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2, 8, 2),
                Margin = new Thickness(10, 0, 10, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = _statusPillText
            };
            Grid.SetColumn(_statusPillBorder, 1);
            hdr.Children.Add(_statusPillBorder);

            StackPanel topBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _btnGenerateQr = WidgetTheme.MakeTacticalButton(
                "📱 Generate QR Code",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(10, 4, 10, 4));
            _btnGenerateQr.Height = 32;
            _btnGenerateQr.Click += delegate { OnGenerateQrClicked(); };
            topBtns.Children.Add(_btnGenerateQr);

            _btnDisableMfa = WidgetTheme.MakeTacticalButton(
                "Disable MFA",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushAmber,
                new Thickness(10, 4, 10, 4));
            _btnDisableMfa.Height = 32;
            _btnDisableMfa.Margin = new Thickness(6, 0, 0, 0);
            _btnDisableMfa.Visibility = Visibility.Collapsed;
            _btnDisableMfa.Click += delegate { OnDisableMfaClicked(); };
            topBtns.Children.Add(_btnDisableMfa);

            Grid.SetColumn(topBtns, 3);
            hdr.Children.Add(topBtns);
            root.Children.Add(hdr);

            // Collapsible QR Enrollment & Verification Drawer
            _qrStagePanel = new Grid
            {
                Margin = new Thickness(0, 9, 0, 4),
                Visibility = Visibility.Collapsed
            };
            _qrStagePanel.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            _qrStagePanel.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            Border qrFrame = new Border
            {
                Background = Brushes.White,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(1.5),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(6),
                Margin = new Thickness(0, 0, 14, 0),
                VerticalAlignment = VerticalAlignment.Top
            };
            _qrImage = new Image
            {
                Width = 152,
                Height = 152,
                Stretch = Stretch.Uniform,
                SnapsToDevicePixels = true
            };
            RenderOptions.SetBitmapScalingMode(_qrImage, BitmapScalingMode.NearestNeighbor);
            qrFrame.Child = _qrImage;
            Grid.SetColumn(qrFrame, 0);
            _qrStagePanel.Children.Add(qrFrame);

            StackPanel formSp = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            TextBlock stepNote = new TextBlock
            {
                Text = "1. Open Microsoft Authenticator or Google Authenticator on your phone and scan this QR code.\n2. Enter the 6-digit code shown in the app below to confirm and enable MFA.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.6,
                Foreground = WidgetTheme.BrushTextPrimary,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 8)
            };
            formSp.Children.Add(stepNote);

            Grid fg = new Grid();
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(165) });
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            fg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            fg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            fg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            AddFieldLabel(fg, 0, "Manual Key (Base32):");
            Grid keyRow = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            keyRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            keyRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            _manualBase32Box = new TextBox
            {
                IsReadOnly = true,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushEmerald,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 10.8,
                FontWeight = FontWeights.SemiBold,
                Padding = new Thickness(7, 4, 7, 4)
            };
            Grid.SetColumn(_manualBase32Box, 0);
            keyRow.Children.Add(_manualBase32Box);

            Button btnCopyKey = WidgetTheme.MakeTacticalButton(
                "Copy Key",
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.BrushCardAltBg,
                WidgetTheme.BrushBorderBright,
                new Thickness(8, 3, 8, 3));
            btnCopyKey.Height = 28;
            btnCopyKey.Margin = new Thickness(6, 0, 0, 0);
            btnCopyKey.Click += delegate
            {
                try
                {
                    if (!string.IsNullOrEmpty(_manualBase32Box.Text))
                    {
                        Clipboard.SetText(_manualBase32Box.Text.Replace(" ", ""));
                        SetFeedback("Copied Base32 setup key to clipboard.", false);
                    }
                }
                catch { }
            };
            Grid.SetColumn(btnCopyKey, 1);
            keyRow.Children.Add(btnCopyKey);
            Grid.SetRow(keyRow, 0);
            Grid.SetColumn(keyRow, 1);
            fg.Children.Add(keyRow);

            AddFieldLabel(fg, 1, "Account Password:");
            _reauthPasswordBox = new PasswordBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.2,
                Padding = new Thickness(7, 4, 7, 4),
                Margin = new Thickness(0, 0, 0, 6),
                ToolTip = "Enter your WinSecurePC password (optional if signed in via linked Windows OS Single Sign-On)"
            };
            Grid.SetRow(_reauthPasswordBox, 1);
            Grid.SetColumn(_reauthPasswordBox, 1);
            fg.Children.Add(_reauthPasswordBox);

            AddFieldLabel(fg, 2, "6-Digit Code from App:");
            Grid confirmRow = new Grid();
            confirmRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(130) });
            confirmRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            confirmRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _verifySixDigitBox = new TextBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushCyan,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(1),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 12.0,
                FontWeight = FontWeights.Bold,
                Padding = new Thickness(8, 4, 8, 4),
                ToolTip = "Enter the current 6-digit code shown in Microsoft Authenticator or Google Authenticator"
            };
            WidgetTheme.HardenTextInput(_verifySixDigitBox, 10);
            Grid.SetColumn(_verifySixDigitBox, 0);
            confirmRow.Children.Add(_verifySixDigitBox);

            _btnConfirmEnable = WidgetTheme.MakeTacticalButton(
                "✓ Verify Code & Enable MFA",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(11, 4, 11, 4));
            _btnConfirmEnable.Height = 32;
            _btnConfirmEnable.Margin = new Thickness(8, 0, 0, 0);
            _btnConfirmEnable.Click += delegate { OnConfirmEnableMfaClicked(); };
            Grid.SetColumn(_btnConfirmEnable, 1);
            confirmRow.Children.Add(_btnConfirmEnable);

            Grid.SetRow(confirmRow, 2);
            Grid.SetColumn(confirmRow, 1);
            fg.Children.Add(confirmRow);

            formSp.Children.Add(fg);
            Grid.SetColumn(formSp, 1);
            _qrStagePanel.Children.Add(formSp);
            root.Children.Add(_qrStagePanel);

            _feedbackText = new TextBlock
            {
                Text = "MFA is optional and off by default. Click 'Generate QR Code' anytime to pair Microsoft Authenticator or Google Authenticator.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.2,
                Foreground = WidgetTheme.BrushTextSecondary,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 5, 0, 0)
            };
            root.Children.Add(_feedbackText);

            Child = root;
        }

        public void SyncFromAccountContext(ActiveAccountContextDto ctx)
        {
            _isCurrentlyEnabled = (ctx != null && ctx.MfaEnabled);
            bool requiredByAdmin = (ctx != null && ctx.MfaRequired);
            string activeMethod = (ctx != null && !string.IsNullOrEmpty(ctx.ActiveMfaMethod)) ? ctx.ActiveMfaMethod : "6-DIGIT TOTP";
            if (_isCurrentlyEnabled)
            {
                _statusPillText.Text = requiredByAdmin ? ("REQUIRED · " + activeMethod) : ("ENABLED · " + activeMethod);
                _statusPillText.Foreground = WidgetTheme.BrushEmerald;
                _statusPillBorder.Background = WidgetTheme.BrushEmeraldDim;
                _statusPillBorder.BorderBrush = WidgetTheme.BrushEmerald;
                _btnGenerateQr.Content = "📱 Rotate / Re-Pair QR Code";
                _btnDisableMfa.Visibility = requiredByAdmin ? Visibility.Collapsed : Visibility.Visible;
                if (_feedbackText != null)
                {
                    _feedbackText.Text = requiredByAdmin
                        ? "MFA is required for your account by Admin Settings (" + activeMethod + " verified)."
                        : "MFA is active on your account. You can rotate your Authenticator QR code or disable optional MFA above.";
                }
            }
            else if (requiredByAdmin)
            {
                _statusPillText.Text = "REQUIRED BY ADMIN · SETUP REQUIRED";
                _statusPillText.Foreground = WidgetTheme.BrushAmberBright;
                _statusPillBorder.Background = WidgetTheme.BrushAmberDim;
                _statusPillBorder.BorderBrush = WidgetTheme.BrushAmber;
                _btnGenerateQr.Content = "📱 Pair Authenticator QR Code";
                _btnDisableMfa.Visibility = Visibility.Collapsed;
                if (_feedbackText != null)
                {
                    _feedbackText.Text = "MFA is required for this account by Admin Settings and must be enrolled via Google/Microsoft Authenticator, Verified Email, or Verified Phone.";
                }
            }
            else
            {
                _statusPillText.Text = "OPTIONAL · OFF";
                _statusPillText.Foreground = WidgetTheme.BrushTextSecondary;
                _statusPillBorder.Background = WidgetTheme.BrushCardAltBg;
                _statusPillBorder.BorderBrush = WidgetTheme.BrushBorder;
                _btnGenerateQr.Content = "📱 Generate QR Code";
                _btnDisableMfa.Visibility = Visibility.Collapsed;
                if (_feedbackText != null)
                {
                    _feedbackText.Text = "MFA is optional unless enabled in Admin Settings. Click 'Generate QR Code' anytime to pair Microsoft or Google Authenticator.";
                }
            }
        }

        public void ConfigureShowcaseQrPreview()
        {
            byte[] showcaseSecret = Encoding.ASCII.GetBytes("12345678901234567890");
            string b32 = TotpQrCodeGenerator.ToBase32Unpadded(showcaseSecret);
            string uri = TotpQrCodeGenerator.BuildOtpAuthUri("WinSecurePC", "secadmin", showcaseSecret);
            _manualBase32Box.Text = TotpQrCodeGenerator.FormatBase32ForManualEntry(b32);
            _qrImage.Source = RenderQrBitmapSource(TotpQrCodeGenerator.EncodeQrMatrix(uri), 4, 3);
            _qrStagePanel.Visibility = Visibility.Visible;
            _feedbackText.Text = "Scan the QR code in Microsoft Authenticator or Google Authenticator, then enter the 6-digit code to activate MFA.";
            _feedbackText.Foreground = WidgetTheme.BrushCyan;
        }

        public void StageAndShowQrNow()
        {
            OnGenerateQrClicked();
        }

        private void OnGenerateQrClicked()
        {
            if (_sendIpc == null) return;
            IpcResponse r = _sendIpc(new IpcRequest { Command = "ACCOUNT_BEGIN_MFA_ENROLLMENT" });
            if (r == null || !r.Ok || string.IsNullOrEmpty(r.ExtraMeta))
            {
                SetFeedback(r != null ? r.Message : "Unable to generate Authenticator QR code.", true);
                return;
            }

            string[] parts = r.ExtraMeta.Split(new char[] { '|' }, 5);
            if (parts.Length < 5)
            {
                SetFeedback("Malformed QR enrollment response.", true);
                return;
            }

            string manualGrouped = parts[2];
            bool curEnabled = (parts[3] == "1");
            string otpAuthUri = parts[4];

            try
            {
                bool[,] matrix = TotpQrCodeGenerator.EncodeQrMatrix(otpAuthUri);
                _qrImage.Source = RenderQrBitmapSource(matrix, 4, 3);
                _manualBase32Box.Text = manualGrouped;
                _verifySixDigitBox.Text = "";
                _qrStagePanel.Visibility = Visibility.Visible;
                if (r.ActiveAccountContext != null) SyncFromAccountContext(r.ActiveAccountContext);
                else if (curEnabled) _btnDisableMfa.Visibility = Visibility.Visible;
                SetFeedback(r.Message, false);
            }
            catch (Exception ex)
            {
                SetFeedback("QR generation error: " + ex.Message, true);
            }
        }

        private void OnConfirmEnableMfaClicked()
        {
            if (_sendIpc == null) return;
            string code = (_verifySixDigitBox.Text ?? "").Trim();
            if (code.Length != 6)
            {
                SetFeedback("Enter the 6-digit verification code from Microsoft Authenticator or Google Authenticator.", true);
                return;
            }

            string pw = _reauthPasswordBox.Password ?? "";
            _reauthPasswordBox.Password = "";

            IpcResponse r = _sendIpc(new IpcRequest
            {
                Command = "ACCOUNT_CONFIRM_OR_DISABLE_MFA",
                Value = pw,
                BoolFlag = true,
                Extra = code
            });
            if (r != null && r.Ok)
            {
                _verifySixDigitBox.Text = "";
                _qrStagePanel.Visibility = Visibility.Collapsed;
                if (r.ActiveAccountContext != null)
                {
                    SyncFromAccountContext(r.ActiveAccountContext);
                    if (_onContextUpdated != null) _onContextUpdated(r.ActiveAccountContext);
                }
                SetFeedback(r.Message, false);
            }
            else
            {
                SetFeedback(r != null ? r.Message : "Failed to verify 6-digit Authenticator code.", true);
            }
        }

        private void OnDisableMfaClicked()
        {
            if (_sendIpc == null) return;
            string pw = _reauthPasswordBox != null ? (_reauthPasswordBox.Password ?? "") : "";
            if (_reauthPasswordBox != null) _reauthPasswordBox.Password = "";

            IpcResponse r = _sendIpc(new IpcRequest
            {
                Command = "ACCOUNT_CONFIRM_OR_DISABLE_MFA",
                Value = pw,
                BoolFlag = false,
                Extra = ""
            });

            // If user isn't linked to current OS SID and hadn't typed password yet, prompt Windows Hello PIN or show password box
            if (r != null && !r.Ok && r.Message != null &&
                r.Message.IndexOf("Reauthentication required", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                if (_qrStagePanel.Visibility != Visibility.Visible)
                {
                    IntPtr hwnd = _ownerWindow != null ? new WindowInteropHelper(_ownerWindow).Handle : IntPtr.Zero;
                    uint pkg;
                    string b64, unpU, unpD, unpP, pinErr;
                    if (AdminPrivilegeGuard.PromptWindowsSecurityForOsSso(
                        hwnd,
                        "Verify Windows Hello PIN or OS credentials to disable WinSecurePC MFA",
                        out pkg, out b64, out unpU, out unpD, out unpP, out pinErr))
                    {
                        r = _sendIpc(new IpcRequest
                        {
                            Command = "ACCOUNT_CONFIRM_OR_DISABLE_MFA",
                            BoolFlag = false,
                            CredUiPackage = pkg,
                            CredUiBufferBase64 = b64
                        });
                    }
                }
            }

            if (r != null && r.Ok)
            {
                _qrStagePanel.Visibility = Visibility.Collapsed;
                if (r.ActiveAccountContext != null)
                {
                    SyncFromAccountContext(r.ActiveAccountContext);
                    if (_onContextUpdated != null) _onContextUpdated(r.ActiveAccountContext);
                }
                SetFeedback(r.Message, false);
            }
            else
            {
                SetFeedback(r != null ? r.Message : "Could not disable MFA.", true);
            }
        }

        private void SetFeedback(string text, bool isError)
        {
            if (_feedbackText == null) return;
            _feedbackText.Text = text ?? "";
            _feedbackText.Foreground = isError ? WidgetTheme.BrushCrimsonBright : WidgetTheme.BrushEmerald;
        }

        private static void AddFieldLabel(Grid g, int row, string label)
        {
            TextBlock tb = WidgetTheme.MakeSingleLineText(
                label,
                10.6,
                FontWeights.SemiBold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontUi);
            tb.VerticalAlignment = VerticalAlignment.Center;
            tb.Margin = new Thickness(0, 0, 8, row < 2 ? 6 : 0);
            Grid.SetRow(tb, row);
            Grid.SetColumn(tb, 0);
            g.Children.Add(tb);
        }

        /// <summary>
        /// Renders a boolean QR matrix into a sharp black-on-white WPF BitmapSource with an ISO/IEC 18004 quiet zone.
        /// </summary>
        public static BitmapSource RenderQrBitmapSource(bool[,] modules, int pixelsPerModule, int quietZoneModules)
        {
            int size = modules.GetLength(0);
            int scale = Math.Max(2, pixelsPerModule);
            int quiet = Math.Max(2, quietZoneModules);
            int fullModules = size + (quiet * 2);
            int pxDim = fullModules * scale;

            int stride = pxDim * 4;
            byte[] pixels = new byte[pxDim * stride];
            // Fill background white (BGRA = 255, 255, 255, 255)
            for (int i = 0; i < pixels.Length; i++) pixels[i] = 255;

            for (int my = 0; my < size; my++)
            {
                for (int mx = 0; mx < size; mx++)
                {
                    if (!modules[my, mx]) continue;
                    int startY = (my + quiet) * scale;
                    int startX = (mx + quiet) * scale;
                    for (int dy = 0; dy < scale; dy++)
                    {
                        int rowBase = (startY + dy) * stride;
                        for (int dx = 0; dx < scale; dx++)
                        {
                            int idx = rowBase + ((startX + dx) * 4);
                            pixels[idx] = 0;       // B
                            pixels[idx + 1] = 0;   // G
                            pixels[idx + 2] = 0;   // R
                            pixels[idx + 3] = 255; // A
                        }
                    }
                }
            }

            BitmapSource bmp = BitmapSource.Create(
                pxDim,
                pxDim,
                96.0,
                96.0,
                PixelFormats.Bgra32,
                null,
                pixels,
                stride);
            bmp.Freeze();
            return bmp;
        }
    }

    /// <summary>
    /// Compact modal dialog wrapper so users on ANY license tier (including Tier 1 Standard) can launch
    /// Microsoft / Google Authenticator QR Code MFA enrollment directly from Settings -> Display &amp; Logs.
    /// </summary>
    public sealed class AuthenticatorMfaQrWindow : Window
    {
        private readonly AuthenticatorMfaQrEnrollmentCard _card;

        public AuthenticatorMfaQrWindow(
            Window owner,
            ActiveAccountContextDto activeCtx,
            Func<IpcRequest, IpcResponse> sendIpc,
            Action<ActiveAccountContextDto> onContextUpdated)
        {
            Owner = owner;
            Title = "WinSecurePC — Microsoft / Google Authenticator MFA Setup";
            Width = 650;
            SizeToContent = SizeToContent.Height;
            WindowStartupLocation = owner != null ? WindowStartupLocation.CenterOwner : WindowStartupLocation.CenterScreen;
            ResizeMode = ResizeMode.NoResize;
            Background = new SolidColorBrush(Color.FromRgb(8, 13, 24));

            Border outer = new Border
            {
                BorderBrush = WidgetTheme.BrushRoyalPurpleOutline,
                BorderThickness = new Thickness(1.6),
                Padding = new Thickness(14)
            };

            StackPanel sp = new StackPanel();
            _card = new AuthenticatorMfaQrEnrollmentCard(this, sendIpc, onContextUpdated);
            _card.SyncFromAccountContext(activeCtx);
            sp.Children.Add(_card);

            Button btnClose = WidgetTheme.MakeTacticalButton(
                "Close",
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.BrushCardAltBg,
                WidgetTheme.BrushBorder,
                new Thickness(14, 5, 14, 5));
            btnClose.Height = 32;
            btnClose.HorizontalAlignment = HorizontalAlignment.Right;
            btnClose.Margin = new Thickness(0, 10, 0, 0);
            btnClose.Click += delegate { Close(); };
            sp.Children.Add(btnClose);

            outer.Child = sp;
            Content = outer;

            Loaded += delegate
            {
                if (activeCtx == null || !activeCtx.MfaEnabled)
                {
                    _card.StageAndShowQrNow();
                }
            };
        }

        public AuthenticatorMfaQrEnrollmentCard EnrollmentCard
        {
            get { return _card; }
        }
    }
}
