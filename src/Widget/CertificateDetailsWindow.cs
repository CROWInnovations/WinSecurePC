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
    public sealed class CertificateDetailsWindow : Window
    {
        private readonly Func<IpcRequest, IpcResponse> _sendIpc;
        private readonly string _remoteIp;
        private readonly int _remotePort;
        private readonly string _processName;

        private Border _outerBorder;
        private TextBlock _headerTitleBlock;
        private TextBox _sniInput;
        private Border _verdictBanner;
        private TextBlock _verdictText;
        private TextBox _valSubject;
        private TextBox _valSan;
        private TextBox _valIssuer;
        private TextBox _valValidity;
        private TextBox _valFingerprint;
        private TextBox _valEngine;
        private TextBox _rawOutputBox;
        private TlsCertInspectionReport _currentReport;

        public CertificateDetailsWindow(
            Window owner,
            Func<IpcRequest, IpcResponse> sendIpc,
            string initialDomain,
            string processName,
            string remoteIp,
            int remotePort,
            TlsCertInspectionReport preloadedReport)
        {
            Owner = owner;
            _sendIpc = sendIpc;
            _remoteIp = remoteIp ?? "";
            _remotePort = remotePort > 0 ? remotePort : 443;
            _processName = processName ?? "";

            Title = "OpenSSL Certificate Inspector — " + _remoteIp + ":" + _remotePort;
            Width = 680;
            Height = 520;
            MinWidth = 560;
            MinHeight = 420;
            WindowStartupLocation = owner != null ? WindowStartupLocation.CenterOwner : WindowStartupLocation.CenterScreen;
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

            string cleanHost = (initialDomain ?? "").Contains("[") || initialDomain == "local-lan.internal" ? "" : (initialDomain ?? "");
            BuildUi(cleanHost);

            if (preloadedReport != null)
            {
                RenderReport(preloadedReport);
            }
            else
            {
                Loaded += delegate { RunOpenSslCheck(_sniInput.Text); };
            }
        }

        private void BuildUi(string initialSni)
        {
            _outerBorder = new Border
            {
                Background = WidgetTheme.BrushWindowBg,
                BorderBrush = WidgetTheme.BrushRoyalPurpleOutline,
                BorderThickness = new Thickness(2.0),
                CornerRadius = new CornerRadius(10)
            };

            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 0 Header
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 1 SNI Bar
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 2 Verdict Banner
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 3 X509 Fields
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // 4 Raw OpenSSL
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 5 Footer Actions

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

            Grid hdrGrid = new Grid();
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            UIElement shield = TrayShieldIconRenderer.CreateVectorShieldGraphic(22, WidgetTheme.BrushCyan);
            Grid.SetColumn(shield, 0);
            hdrGrid.Children.Add(shield);

            _headerTitleBlock = WidgetTheme.MakeSingleLineText(
                string.Format("  OPENSSL TLS CERTIFICATE INSPECTOR  ·  DST {0}:{1}", _remoteIp, _remotePort),
                12.5, FontWeights.Bold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontMono);
            Grid.SetColumn(_headerTitleBlock, 1);
            hdrGrid.Children.Add(_headerTitleBlock);

            Button closeBtn = WidgetTheme.MakeTacticalButton("Close", WidgetTheme.BrushCrimson, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 3, 10, 3));
            closeBtn.Click += delegate { Close(); };
            Grid.SetColumn(closeBtn, 2);
            hdrGrid.Children.Add(closeBtn);
            hdr.Child = hdrGrid;
            Grid.SetRow(hdr, 0);
            root.Children.Add(hdr);

            // Row 1: SNI Domain Input + Re-Verify Button
            Grid sniBar = new Grid { Margin = new Thickness(14, 10, 14, 6) };
            sniBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            sniBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            sniBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock sniLbl = WidgetTheme.MakeSingleLineText("SNI Domain: ", 11.5, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            sniLbl.Margin = new Thickness(0, 0, 8, 0);
            Grid.SetColumn(sniLbl, 0);
            sniBar.Children.Add(sniLbl);

            _sniInput = new TextBox
            {
                Text = initialSni ?? "",
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 4, 8, 4),
                Margin = new Thickness(0, 0, 8, 0),
                MinHeight = 28,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 12,
                VerticalContentAlignment = VerticalAlignment.Center
            };
            WidgetTheme.HardenTextInput(_sniInput, InputSecurityGuard.MaxDomainLength);
            Grid.SetColumn(_sniInput, 1);
            sniBar.Children.Add(_sniInput);

            Button reverifyBtn = WidgetTheme.MakeTacticalButton("Verify with OpenSSL", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(12, 4, 12, 4));
            reverifyBtn.Click += delegate { RunOpenSslCheck(_sniInput.Text); };
            Grid.SetColumn(reverifyBtn, 2);
            sniBar.Children.Add(reverifyBtn);
            Grid.SetRow(sniBar, 1);
            root.Children.Add(sniBar);

            // Row 2: Verdict Banner
            _verdictText = WidgetTheme.MakeSingleLineText("Querying peer X.509 certificate via OpenSSL...", 12, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            _verdictBanner = new Border
            {
                Background = WidgetTheme.BrushCyanDim,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 7, 12, 7),
                Margin = new Thickness(14, 2, 14, 8),
                Child = _verdictText
            };
            Grid.SetRow(_verdictBanner, 2);
            root.Children.Add(_verdictBanner);

            // Row 3: Structured Certificate Fields Card
            Border fieldsCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 8, 12, 8),
                Margin = new Thickness(14, 0, 14, 8)
            };
            Grid fg = new Grid();
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(130) });
            fg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            for (int r = 0; r < 6; r++) fg.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            AddFieldRow(fg, 0, "Subject:", out _valSubject);
            AddFieldRow(fg, 1, "SAN Domains:", out _valSan);
            AddFieldRow(fg, 2, "Issuer CA:", out _valIssuer);
            AddFieldRow(fg, 3, "Validity Window:", out _valValidity);
            AddFieldRow(fg, 4, "SHA-256 Thumbprint:", out _valFingerprint);
            AddFieldRow(fg, 5, "Verifier Engine:", out _valEngine);

            fieldsCard.Child = fg;
            Grid.SetRow(fieldsCard, 3);
            root.Children.Add(fieldsCard);

            // Row 4: Raw OpenSSL Output
            _rawOutputBox = new TextBox
            {
                IsReadOnly = true,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextSecondary,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Margin = new Thickness(14, 0, 14, 8),
                Padding = new Thickness(8),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11,
                TextWrapping = TextWrapping.NoWrap,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto
            };
            Grid.SetRow(_rawOutputBox, 4);
            root.Children.Add(_rawOutputBox);

            // Row 5: Copy Action Bar
            StackPanel bottomRow = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                Margin = new Thickness(14, 0, 14, 10)
            };
            Button copyCertBtn = WidgetTheme.MakeTacticalButton("Copy Full OpenSSL Report", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(12, 4, 12, 4));
            copyCertBtn.Click += delegate
            {
                if (_currentReport != null)
                {
                    Clipboard.SetText(string.Format("Endpoint: {0}:{1}\r\nSNI: {2}\r\nStatus: {3}\r\nSubject: {4}\r\nIssuer: {5}\r\nValidity: {6} -> {7}\r\nSHA256: {8}\r\n\r\n{9}",
                        _currentReport.RemoteIp, _currentReport.RemotePort, _currentReport.SniHostname,
                        _currentReport.VerifyStatusLine, _currentReport.Subject, _currentReport.Issuer,
                        _currentReport.NotBefore, _currentReport.NotAfter, _currentReport.Sha256Fingerprint, _currentReport.RawOutput));
                }
            };
            bottomRow.Children.Add(copyCertBtn);
            Grid.SetRow(bottomRow, 5);
            root.Children.Add(bottomRow);

            _outerBorder.Child = root;
            Content = _outerBorder;
            Icon = TrayShieldIconRenderer.CreateWindowTaskbarIconSource(ShieldVisualState.Enforcing);
            WidgetTheme.ApplyAppFontSizeToSubtree(_outerBorder, UserDisplaySettings.Current.AppFontSize);
        }

        private static void AddFieldRow(Grid g, int row, string label, out TextBox valBlock)
        {
            TextBlock lbl = WidgetTheme.MakeSingleLineText(label, 11.2, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            lbl.Margin = new Thickness(0, 2, 8, 2);
            Grid.SetRow(lbl, row);
            Grid.SetColumn(lbl, 0);
            g.Children.Add(lbl);

            valBlock = new TextBox
            {
                Text = "—",
                IsReadOnly = true,
                Background = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                Padding = new Thickness(0),
                Margin = new Thickness(0, 2, 0, 2),
                FontSize = 11.2,
                FontWeight = FontWeights.Normal,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                FontFamily = WidgetTheme.FontMono,
                VerticalContentAlignment = VerticalAlignment.Center,
                TextWrapping = TextWrapping.NoWrap
            };
            Grid.SetRow(valBlock, row);
            Grid.SetColumn(valBlock, 1);
            g.Children.Add(valBlock);
        }

        private void RunOpenSslCheck(string sniDomain)
        {
            string cleanSni = (sniDomain ?? "").Trim();
            if (!string.IsNullOrEmpty(cleanSni))
            {
                string normSni;
                string sniErr;
                if (!InputSecurityGuard.IsStrictDomainOrTld(cleanSni, false, out normSni, out sniErr))
                {
                    _verdictBanner.Background = WidgetTheme.BrushCrimsonDim;
                    _verdictBanner.BorderBrush = WidgetTheme.BrushCrimson;
                    _verdictText.Foreground = WidgetTheme.BrushCrimson;
                    _verdictText.Text = "Rejected SNI domain: " + sniErr;
                    return;
                }
                cleanSni = normSni;
            }
            _verdictBanner.Background = WidgetTheme.BrushCyanDim;
            _verdictBanner.BorderBrush = WidgetTheme.BrushCyan;
            _verdictText.Foreground = WidgetTheme.BrushCyan;
            _verdictText.Text = "Running OpenSSL X.509 handshake & chain validation...";

            System.Threading.ThreadPool.QueueUserWorkItem(delegate
            {
                IpcResponse resp = null;
                try
                {
                    resp = _sendIpc(new IpcRequest
                    {
                        Command = "VERIFY_CERT",
                        Key = cleanSni,
                        Value = _remoteIp,
                        Extra = _processName,
                        Minutes = _remotePort
                    });
                }
                catch (Exception ex)
                {
                    resp = new IpcResponse { Ok = false, Message = ex.Message };
                }

                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (!IsLoaded) return;
                    if (resp != null && resp.CertReport != null)
                    {
                        RenderReport(resp.CertReport);
                    }
                    else
                    {
                        _verdictBanner.Background = WidgetTheme.BrushCrimsonDim;
                        _verdictBanner.BorderBrush = WidgetTheme.BrushCrimson;
                        _verdictText.Foreground = WidgetTheme.BrushCrimson;
                        _verdictText.Text = resp != null && !string.IsNullOrEmpty(resp.Message) ? resp.Message : "Certificate inspection failed.";
                    }
                }));
            });
        }

        public void RenderReport(TlsCertInspectionReport rep)
        {
            _currentReport = rep;
            if (!string.IsNullOrEmpty(rep.RemoteIp) && _headerTitleBlock != null)
            {
                string dispTarget = (!string.IsNullOrEmpty(rep.SniHostname) && !string.Equals(rep.SniHostname, rep.RemoteIp, StringComparison.OrdinalIgnoreCase))
                    ? (rep.SniHostname + " (" + rep.RemoteIp + ":" + rep.RemotePort + ")")
                    : (rep.RemoteIp + ":" + rep.RemotePort);
                _headerTitleBlock.Text = "  OPENSSL TLS CERTIFICATE INSPECTOR  ·  DST " + dispTarget;
                Title = "OpenSSL Certificate Inspector — " + dispTarget;
            }
            if (!string.IsNullOrEmpty(rep.DiscoveredDomain) && string.IsNullOrWhiteSpace(_sniInput.Text))
            {
                _sniInput.Text = rep.DiscoveredDomain;
            }

            SolidColorBrush fg = rep.IsValid
                ? WidgetTheme.BrushEmerald
                : (rep.IsHighRiskCa ? WidgetTheme.BrushAmber : WidgetTheme.BrushCrimson);
            SolidColorBrush bg = rep.IsValid
                ? WidgetTheme.BrushEmeraldDim
                : (rep.IsHighRiskCa ? WidgetTheme.BrushAmberDim : WidgetTheme.BrushCrimsonDim);

            _verdictBanner.Background = bg;
            _verdictBanner.BorderBrush = fg;
            _verdictText.Foreground = fg;
            _verdictText.Text = string.Format("{0}  —  {1}", rep.Badge ?? "RESULT", rep.VerifyStatusLine ?? "");

            _valSubject.Text = string.IsNullOrEmpty(rep.Subject) ? "—" : rep.Subject;
            _valSubject.ToolTip = _valSubject.Text;
            _valSan.Text = string.IsNullOrEmpty(rep.SubjectAltNames) ? "—" : rep.SubjectAltNames;
            _valSan.ToolTip = _valSan.Text;
            _valIssuer.Text = string.IsNullOrEmpty(rep.Issuer) ? "—" : rep.Issuer;
            _valIssuer.ToolTip = _valIssuer.Text;
            _valValidity.Text = (!string.IsNullOrEmpty(rep.NotBefore) || !string.IsNullOrEmpty(rep.NotAfter))
                ? string.Format("{0}  ->  {1}", rep.NotBefore, rep.NotAfter)
                : "—";
            _valFingerprint.Text = string.IsNullOrEmpty(rep.Sha256Fingerprint) ? "—" : rep.Sha256Fingerprint;
            _valFingerprint.ToolTip = _valFingerprint.Text;
            _valEngine.Text = string.IsNullOrEmpty(rep.EngineUsed) ? "OpenSSL CLI" : rep.EngineUsed;
            _rawOutputBox.Text = string.IsNullOrEmpty(rep.RawOutput) ? rep.VerifyStatusLine : rep.RawOutput;
        }

        public void SaveRenderedPng(string filePath)
        {
            UpdateLayout();
            int pxW = (int)Math.Max(400, Math.Round(ActualWidth));
            int pxH = (int)Math.Max(300, Math.Round(ActualHeight));
            RenderTargetBitmap rtb = new RenderTargetBitmap(pxW, pxH, 96, 96, PixelFormats.Pbgra32);
            rtb.Render(_outerBorder);
            PngBitmapEncoder enc = new PngBitmapEncoder();
            enc.Frames.Add(BitmapFrame.Create(rtb));
            using (FileStream fs = new FileStream(filePath, FileMode.Create, FileAccess.Write))
            {
                enc.Save(fs);
            }
        }
    }
}
