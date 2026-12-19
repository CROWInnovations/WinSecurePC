using System;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shell;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    /// <summary>
    /// Dedicated Quick Block modal window for blocking single IPs, IPv4/IPv6 CIDR subnets, IPv4 start-end ranges, or Domains.
    /// </summary>
    public sealed class QuickBlockDialog : Window
    {
        private TextBox _targetBox;
        private Button _scopeBtn;
        private int _scopeIdx; // 0 = Permanent, 1 = 15 Minutes
        private static readonly string[] Scopes = new string[] { "Permanent", "15 Minutes" };
        private TextBlock _errorText;

        public string TargetValue { get; private set; }
        public int DurationMinutes { get; private set; }

        public QuickBlockDialog(Window owner, string initialText)
        {
            Owner = owner;
            Title = "WinSecurePC — Quick Block IP, CIDR, Range, or Domain";
            Width = 490;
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

            BuildUi(initialText);
            Loaded += delegate { _targetBox.Focus(); _targetBox.SelectAll(); };
        }

        private void BuildUi(string initialText)
        {
            Border outer = new Border
            {
                Background = WidgetTheme.BrushWindowBg,
                BorderBrush = WidgetTheme.BrushRoyalPurpleOutline,
                BorderThickness = new Thickness(2.0),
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

            UIElement shield = TrayShieldIconRenderer.CreateVectorShieldGraphic(22, WidgetTheme.BrushCrimson);
            Grid.SetColumn(shield, 0);
            hg.Children.Add(shield);

            TextBlock title = WidgetTheme.MakeSingleLineText(
                "  QUICK BLOCK  ·  IP, CIDR, IP RANGE, OR DOMAIN",
                12.2, FontWeights.Bold, WidgetTheme.BrushCrimson, WidgetTheme.FontMono);
            Grid.SetColumn(title, 1);
            hg.Children.Add(title);

            Button closeBtn = WidgetTheme.MakeTacticalButton("X", WidgetTheme.BrushCrimson, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            closeBtn.Click += delegate { DialogResult = false; Close(); };
            Grid.SetColumn(closeBtn, 2);
            hg.Children.Add(closeBtn);
            hdr.Child = hg;
            root.Children.Add(hdr);

            StackPanel body = new StackPanel { Margin = new Thickness(16, 12, 16, 14) };

            TextBlock examples = new TextBlock
            {
                Text = "Supported formats (anti-lockout protected):\n• Single IP: 198.51.100.42  or  2001:db8::1\n• CIDR Subnet (>= /16 IPv4 · >= /48 IPv6): 203.0.113.0/24  or  2001:db8:abcd::/48\n• IP Range (max 65,536 hosts): 198.51.100.1-198.51.100.255\n• Domain / TLD: ad-sync.example.ru  or  .xyz",
                Foreground = WidgetTheme.BrushTextSecondary,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.2,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 10)
            };
            body.Children.Add(examples);

            body.Children.Add(WidgetTheme.MakeSingleLineText("Target to Block:", 11.2, FontWeights.SemiBold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi));
            _targetBox = new TextBox
            {
                Text = initialText ?? "",
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCrimson,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 6, 8, 6),
                Margin = new Thickness(0, 4, 0, 10),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 12.5
            };
            WidgetTheme.HardenTextInput(_targetBox, InputSecurityGuard.MaxUiTargetLength);
            _targetBox.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Enter) { e.Handled = true; TryConfirm(); }
                else if (e.Key == Key.Escape) { e.Handled = true; DialogResult = false; Close(); }
            };
            body.Children.Add(_targetBox);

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

            Grid btnRow = new Grid { Margin = new Thickness(0, 2, 0, 0) };
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            btnRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _scopeBtn = WidgetTheme.MakeTacticalButton("Scope: Permanent", WidgetTheme.BrushAmber, WidgetTheme.BrushInputBg, WidgetTheme.BrushBorder, new Thickness(10, 5, 10, 5));
            _scopeBtn.Click += delegate
            {
                _scopeIdx = (_scopeIdx + 1) % Scopes.Length;
                Button fresh = WidgetTheme.MakeTacticalButton("Scope: " + Scopes[_scopeIdx], _scopeBtn.Foreground, _scopeBtn.Background, _scopeBtn.BorderBrush, _scopeBtn.Padding);
                _scopeBtn.Template = fresh.Template;
            };
            Grid.SetColumn(_scopeBtn, 0);
            btnRow.Children.Add(_scopeBtn);

            Button cancelBtn = WidgetTheme.MakeTacticalButton("Cancel", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(12, 5, 12, 5));
            cancelBtn.Margin = new Thickness(0, 0, 8, 0);
            cancelBtn.Click += delegate { DialogResult = false; Close(); };
            Grid.SetColumn(cancelBtn, 2);
            btnRow.Children.Add(cancelBtn);

            Button blockBtn = WidgetTheme.MakeTacticalButton("Block Target", WidgetTheme.BrushCrimson, WidgetTheme.BrushCrimsonDim, WidgetTheme.BrushCrimson, new Thickness(14, 5, 14, 5));
            blockBtn.Click += delegate { TryConfirm(); };
            Grid.SetColumn(blockBtn, 3);
            btnRow.Children.Add(blockBtn);

            body.Children.Add(btnRow);
            root.Children.Add(body);
            outer.Child = root;
            Content = outer;
            Icon = TrayShieldIconRenderer.CreateWindowTaskbarIconSource(ShieldVisualState.Enforcing);
            WidgetTheme.ApplyAppFontSizeToSubtree(outer, UserDisplaySettings.Current.AppFontSize);
        }

        private void TryConfirm()
        {
            string raw = (_targetBox.Text ?? "").Trim();
            string kind;
            string cleanVal;
            string err;
            if (!NetworkRuleMatcher.ClassifyQuickBlockInput(raw, out kind, out cleanVal, out err))
            {
                _errorText.Text = err;
                _errorText.Visibility = Visibility.Visible;
                return;
            }
            TargetValue = raw;
            DurationMinutes = _scopeIdx == 1 ? 15 : 0;
            DialogResult = true;
            Close();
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
