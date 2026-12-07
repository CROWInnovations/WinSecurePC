using System;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shell;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    /// <summary>
    /// Prompts for a Windows Administrator password or Windows Hello PIN before allowing policy, rule, or log modifications.
    /// </summary>
    public sealed class AdminPasswordDialog : Window
    {
        private readonly string _actionDescription;
        private readonly Func<IpcRequest, IpcResponse> _sendIpc;
        private TextBox _userBox;
        private PasswordBox _passBox;
        private TextBlock _errorText;

        public string IssuedTicket { get; private set; }

        public AdminPasswordDialog(Window owner, string actionDescription, Func<IpcRequest, IpcResponse> sendIpc)
        {
            Owner = owner;
            _actionDescription = actionDescription;
            _sendIpc = sendIpc;
            Title = "WinSecurePC — Administrator Verification";
            Width = 470;
            SizeToContent = SizeToContent.Height;
            ResizeMode = ResizeMode.NoResize;
            WindowStartupLocation = owner != null && owner.IsVisible
                ? WindowStartupLocation.CenterOwner
                : WindowStartupLocation.CenterScreen;
            WindowStyle = WindowStyle.None;
            Background = WidgetTheme.BrushWindowBg;
            Topmost = true;

            WindowChrome.SetWindowChrome(this, new WindowChrome
            {
                CaptionHeight = 0,
                CornerRadius = new CornerRadius(10),
                GlassFrameThickness = new Thickness(0),
                ResizeBorderThickness = new Thickness(0),
                UseAeroCaptionButtons = false
            });

            BuildUi(actionDescription);
            Loaded += delegate
            {
                if (!string.IsNullOrEmpty(_userBox.Text))
                    _passBox.Focus();
                else
                    _userBox.Focus();
            };
        }

        private void BuildUi(string actionDescription)
        {
            Border outer = new Border
            {
                Background = WidgetTheme.BrushWindowBg,
                BorderBrush = WidgetTheme.BrushAmber,
                BorderThickness = new Thickness(1.3),
                CornerRadius = new CornerRadius(10)
            };

            StackPanel root = new StackPanel();

            Border hdr = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, 0, 1),
                CornerRadius = new CornerRadius(10, 10, 0, 0),
                Padding = new Thickness(14, 10, 12, 10)
            };
            hdr.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (e.LeftButton == MouseButtonState.Pressed) { try { DragMove(); } catch { } }
            };

            Grid hg = new Grid();
            hg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            UIElement shield = TrayShieldIconRenderer.CreateVectorShieldGraphic(22, WidgetTheme.BrushAmber);
            Grid.SetColumn(shield, 0);
            hg.Children.Add(shield);

            TextBlock title = WidgetTheme.MakeSingleLineText(
                "  ADMINISTRATOR PASSWORD / PIN REQUIRED",
                12.2, FontWeights.Bold, WidgetTheme.BrushAmber, WidgetTheme.FontMono);
            Grid.SetColumn(title, 1);
            hg.Children.Add(title);

            Button closeBtn = WidgetTheme.MakeTacticalButton("X", WidgetTheme.BrushCrimson, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            closeBtn.Click += delegate { DialogResult = false; Close(); };
            Grid.SetColumn(closeBtn, 2);
            hg.Children.Add(closeBtn);
            hdr.Child = hg;
            root.Children.Add(hdr);

            StackPanel body = new StackPanel { Margin = new Thickness(16, 12, 16, 14) };

            TextBlock desc = new TextBlock
            {
                Text = "Viewing telemetry and logs is open, but Administrator privileges are required to:\n• " +
                       (string.IsNullOrEmpty(actionDescription) ? "Modify WinSecurePC policies, firewall rules, or logs" : actionDescription),
                Foreground = WidgetTheme.BrushTextPrimary,
                FontFamily = WidgetTheme.FontUi,
                FontSize = 12,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 12)
            };
            body.Children.Add(desc);

            body.Children.Add(WidgetTheme.MakeSingleLineText("Windows Administrator Username:", 11.2, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi));
            _userBox = new TextBox
            {
                Text = Environment.UserName ?? "",
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 5, 8, 5),
                Margin = new Thickness(0, 4, 0, 10),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 12
            };
            _userBox.KeyDown += OnInputKeyDown;
            body.Children.Add(_userBox);

            body.Children.Add(WidgetTheme.MakeSingleLineText("Administrator Password (or click Windows Security / PIN below):", 11.2, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi));
            _passBox = new PasswordBox
            {
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 5, 8, 5),
                Margin = new Thickness(0, 4, 0, 8),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 12
            };
            _passBox.KeyDown += OnInputKeyDown;
            body.Children.Add(_passBox);

            _errorText = new TextBlock
            {
                Text = "",
                Foreground = WidgetTheme.BrushCrimson,
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.5,
                TextWrapping = TextWrapping.Wrap,
                Visibility = Visibility.Collapsed,
                Margin = new Thickness(0, 0, 0, 8)
            };
            body.Children.Add(_errorText);

            Grid btnRow = new Grid { Margin = new Thickness(0, 4, 0, 0) };
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            Button pinBtn = WidgetTheme.MakeTacticalButton("Windows Security / PIN...", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(10, 5, 10, 5));
            pinBtn.ToolTip = "Open the native Windows Security prompt (supports Windows Hello PIN, Fingerprint, Microsoft Account, or Local Admin)";
            pinBtn.Click += OnWindowsSecurityPinClicked;
            Grid.SetColumn(pinBtn, 0);
            btnRow.Children.Add(pinBtn);

            Button cancelBtn = WidgetTheme.MakeTacticalButton("Cancel", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(12, 5, 12, 5));
            cancelBtn.Margin = new Thickness(0, 0, 8, 0);
            cancelBtn.Click += delegate { DialogResult = false; Close(); };
            Grid.SetColumn(cancelBtn, 2);
            btnRow.Children.Add(cancelBtn);

            Button authBtn = WidgetTheme.MakeTacticalButton("Verify Password", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(14, 5, 14, 5));
            authBtn.Click += delegate { TryAuthenticatePassword(); };
            Grid.SetColumn(authBtn, 3);
            btnRow.Children.Add(authBtn);

            body.Children.Add(btnRow);
            root.Children.Add(body);
            outer.Child = root;
            Content = outer;
        }

        private void OnInputKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter)
            {
                e.Handled = true;
                TryAuthenticatePassword();
            }
            else if (e.Key == Key.Escape)
            {
                e.Handled = true;
                DialogResult = false;
                Close();
            }
        }

        private void TryAuthenticatePassword()
        {
            string u = (_userBox.Text ?? "").Trim();
            string p = _passBox.Password ?? "";
            if (string.IsNullOrEmpty(u) || string.IsNullOrEmpty(p))
            {
                ShowError("Enter your Administrator password, or click 'Windows Security / PIN...' to use your Windows Hello PIN.");
                return;
            }

            IpcResponse resp = _sendIpc != null
                ? _sendIpc(new IpcRequest
                {
                    Command = "AUTH_ADMIN",
                    AdminUser = u,
                    AdminPassword = p
                })
                : null;

            if (resp != null && resp.Ok && !string.IsNullOrEmpty(resp.AdminTicket))
            {
                IssuedTicket = resp.AdminTicket;
                DialogResult = true;
                Close();
                return;
            }

            ShowError(resp != null && !string.IsNullOrEmpty(resp.Message)
                ? resp.Message
                : "Administrator authentication failed.");
        }

        private void OnWindowsSecurityPinClicked(object sender, RoutedEventArgs e)
        {
            bool ownerWasTopmost = Owner != null && Owner.Topmost;
            try
            {
                // Drop Topmost while native Windows Security modal dialog is shown so it always appears in front!
                if (Owner != null) Owner.Topmost = false;
                Topmost = false;

                IntPtr hwnd = new WindowInteropHelper(this).Handle;
                uint pkg;
                string b64;
                string uUser, uDom, uPass;
                string promptErr;
                if (!AdminPrivilegeGuard.PromptWindowsSecurityPinOrPassword(hwnd, _actionDescription, out pkg, out b64, out uUser, out uDom, out uPass, out promptErr))
                {
                    ShowError(promptErr ?? "Windows Security prompt cancelled.");
                    return;
                }

                IpcResponse resp = _sendIpc != null
                    ? _sendIpc(new IpcRequest
                    {
                        Command = "AUTH_ADMIN",
                        CredUiPackage = pkg,
                        CredUiBufferBase64 = b64,
                        AdminUser = uUser,
                        AdminDomain = uDom,
                        AdminPassword = uPass
                    })
                    : null;

                if (resp != null && resp.Ok && !string.IsNullOrEmpty(resp.AdminTicket))
                {
                    IssuedTicket = resp.AdminTicket;
                    DialogResult = true;
                    Close();
                    return;
                }

                ShowError(resp != null && !string.IsNullOrEmpty(resp.Message)
                    ? resp.Message
                    : "Windows PIN / Security verification did not match an Administrator account.");
            }
            finally
            {
                Topmost = true;
                if (Owner != null) Owner.Topmost = ownerWasTopmost;
            }
        }

        private void ShowError(string msg)
        {
            _errorText.Text = msg;
            _errorText.Visibility = Visibility.Visible;
        }

        public void SetNeutralShowcaseUsername(string username)
        {
            if (_userBox != null) _userBox.Text = username ?? "secops-admin";
        }

        public void SaveRenderedPng(string filePath)
        {
            UpdateLayout();
            UIElement rootEl = Content as UIElement;
            if (rootEl == null) return;
            int pxW = (int)Math.Max(320, Math.Round(ActualWidth));
            int pxH = (int)Math.Max(140, Math.Round(ActualHeight));
            RenderTargetBitmap rtb = new RenderTargetBitmap(pxW, pxH, 96, 96, PixelFormats.Pbgra32);
            rtb.Render(rootEl);
            PngBitmapEncoder enc = new PngBitmapEncoder();
            enc.Frames.Add(BitmapFrame.Create(rtb));
            string dir = Path.GetDirectoryName(filePath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
            using (FileStream fs = new FileStream(filePath, FileMode.Create, FileAccess.Write))
            {
                enc.Save(fs);
            }
        }
    }
}
