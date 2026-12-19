using System;
using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    /// <summary>
    /// Commercial Post-Quantum License Activation &amp; Annual Renewal Control.
    /// Renders in two modes:
    /// 1. Full-Lock Gate Overlay (isFullLockOverlay = true): Opaque window-wide lock screen covering the entire
    ///    dashboard when unlicensed or when a 1-year customer license expires.
    /// 2. Settings Sub-Page Card (isFullLockOverlay = false): Embedded inside Settings -&gt; License &amp; Annual Renewal
    ///    for inspecting active tier entitlements, Machine ID, remaining days, and applying annual renewal/upgrade keys.
    /// </summary>
    public sealed class LicenseActivationControl : Grid
    {
        private readonly bool _isFullLockOverlay;
        private readonly Func<string, string, string, string, IpcResponse> _onSubmitActivation;
        private readonly Action _onMinimizeWindow;
        private readonly Action _onExitApplication;
        private readonly MouseButtonEventHandler _onDragWindow;

        private Border _statusPillBorder;
        private TextBlock _statusPillText;
        private TextBlock _headlineText;
        private TextBlock _subHeadlineText;

        private TextBlock _activeCustomerVal;
        private TextBlock _activeTierVal;
        private TextBlock _activeExpiryVal;
        private TextBlock _activeCryptoVal;
        private Border _activeSummaryCard;

        private TextBox _hwFingerprintBox;
        private Button _copyHwBtn;

        private TextBox _customerIdBox;
        private TextBox _tierBox;
        private TextBox _expirationBox;
        private TextBox _licenseKeyBox;

        private TextBlock _feedbackText;
        private Button _activateBtn;

        public LicenseActivationControl(
            bool isFullLockOverlay,
            Func<string, string, string, string, IpcResponse> onSubmitActivation,
            MouseButtonEventHandler onDragWindow = null,
            Action onMinimizeWindow = null,
            Action onExitApplication = null)
        {
            _isFullLockOverlay = isFullLockOverlay;
            _onSubmitActivation = onSubmitActivation;
            _onDragWindow = onDragWindow;
            _onMinimizeWindow = onMinimizeWindow;
            _onExitApplication = onExitApplication;

            BuildUi();
        }

        private static readonly Brush LocalPanelBg = FreezeRgb(9, 16, 29);
        private static readonly Brush LocalDarkLockBg = FreezeRgb(9, 15, 27);
        private static readonly Brush LocalBtnDarkFg = FreezeRgb(5, 18, 28);

        private static Brush FreezeRgb(byte r, byte g, byte b)
        {
            SolidColorBrush br = new SolidColorBrush(Color.FromRgb(r, g, b));
            br.Freeze();
            return br;
        }

        private void BuildUi()
        {
            if (_isFullLockOverlay)
            {
                Background = LocalDarkLockBg;
                RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

                Border topChrome = BuildFullLockTopChromeBar();
                SetRow(topChrome, 0);
                Children.Add(topChrome);

                ScrollViewer sv = new ScrollViewer
                {
                    VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                    HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                    Padding = new Thickness(20, 16, 20, 20)
                };
                Border centerCard = BuildCoreLicenseCard();
                centerCard.MaxWidth = 740;
                centerCard.HorizontalAlignment = HorizontalAlignment.Center;
                centerCard.VerticalAlignment = VerticalAlignment.Center;
                sv.Content = centerCard;
                SetRow(sv, 1);
                Children.Add(sv);
            }
            else
            {
                ScrollViewer sv = new ScrollViewer
                {
                    VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                    HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                    Padding = new Thickness(6, 4, 6, 10)
                };
                Border card = BuildCoreLicenseCard();
                card.HorizontalAlignment = HorizontalAlignment.Stretch;
                card.VerticalAlignment = VerticalAlignment.Top;
                sv.Content = card;
                Children.Add(sv);
            }
        }

        private Border BuildFullLockTopChromeBar()
        {
            Border bar = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(16, 9, 14, 9)
            };
            if (_onDragWindow != null)
            {
                bar.MouseLeftButtonDown += _onDragWindow;
            }

            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel brand = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            ContentControl shield = new ContentControl
            {
                Width = 22,
                Height = 22,
                Margin = new Thickness(0, 0, 8, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Content = TrayShieldIconRenderer.CreateVectorShieldGraphic(22, WidgetTheme.BrushCyan)
            };
            brand.Children.Add(shield);
            brand.Children.Add(WidgetTheme.MakeSingleLineText("WINSECUREPC", 13.0, FontWeights.Bold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi));
            brand.Children.Add(WidgetTheme.MakeSingleLineText("  v" + AppConstants.Version + "  ·  COMMERCIAL LICENSE GATE", 10.5, FontWeights.SemiBold, WidgetTheme.BrushCyan, WidgetTheme.FontMono));
            SetColumn(brand, 0);
            g.Children.Add(brand);

            StackPanel winBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            if (_onMinimizeWindow != null)
            {
                Button minBtn = MakeSleekActionButton("Minimize", WidgetTheme.BrushCardBg, WidgetTheme.BrushTextSecondary, WidgetTheme.BrushBorderBright, 30);
                minBtn.Margin = new Thickness(0, 0, 8, 0);
                minBtn.Click += delegate { _onMinimizeWindow(); };
                winBtns.Children.Add(minBtn);
            }
            if (_onExitApplication != null)
            {
                Button exitBtn = MakeSleekActionButton("Exit", WidgetTheme.BrushCardBg, WidgetTheme.BrushCrimsonBright, WidgetTheme.BrushCrimsonBright, 30);
                exitBtn.Click += delegate { _onExitApplication(); };
                winBtns.Children.Add(exitBtn);
            }
            SetColumn(winBtns, 1);
            g.Children.Add(winBtns);

            bar.Child = g;
            return bar;
        }

        private Border BuildCoreLicenseCard()
        {
            Border outer = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1.2),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(18, 16, 18, 16)
            };

            StackPanel stack = new StackPanel();

            // 1. Title Row + Status Badge
            Grid titleRow = new Grid();
            titleRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            titleRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel headLeft = new StackPanel();
            _headlineText = new TextBlock
            {
                Text = _isFullLockOverlay
                    ? "Post-Quantum License Activation Required"
                    : "Commercial License & Annual Renewal",
                FontSize = 15.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = WidgetTheme.BrushTextPrimary,
                TextWrapping = TextWrapping.NoWrap,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            _subHeadlineText = new TextBlock
            {
                Text = "Hardware-bound NIST FIPS 204 ML-DSA-87 annual subscription (STANDARD · PRO · ENTERPRISE).",
                FontSize = 12,
                Foreground = WidgetTheme.BrushTextSecondary,
                Margin = new Thickness(0, 3, 0, 0),
                TextWrapping = TextWrapping.Wrap
            };
            headLeft.Children.Add(_headlineText);
            headLeft.Children.Add(_subHeadlineText);
            SetColumn(headLeft, 0);
            titleRow.Children.Add(headLeft);

            _statusPillText = WidgetTheme.MakeSingleLineText("LICENSE REQUIRED", 10.5, FontWeights.Bold, WidgetTheme.BrushAmber, WidgetTheme.FontMono);
            _statusPillBorder = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushAmber,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(10, 4, 10, 4),
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(12, 0, 0, 0),
                Child = _statusPillText
            };
            SetColumn(_statusPillBorder, 1);
            titleRow.Children.Add(_statusPillBorder);
            stack.Children.Add(titleRow);

            // 2. Active Entitlement Summary Grid (shown in Settings or when an expired license was previously present)
            _activeSummaryCard = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(14, 10, 14, 10),
                Margin = new Thickness(0, 12, 0, 0),
                Visibility = _isFullLockOverlay ? Visibility.Collapsed : Visibility.Visible
            };
            Grid sumGrid = new Grid();
            sumGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            sumGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            sumGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            sumGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            _activeCustomerVal = AddKvCell(sumGrid, 0, 0, "CUSTOMER ID", "—");
            _activeTierVal = AddKvCell(sumGrid, 0, 1, "ACTIVE ACCESS TIER", "UNLICENSED");
            _activeExpiryVal = AddKvCell(sumGrid, 1, 0, "EXPIRATION / RENEWAL", "—");
            _activeCryptoVal = AddKvCell(sumGrid, 1, 1, "PQC SIGNATURE ENGINE", "FIPS 204 ML-DSA-87");
            _activeSummaryCard.Child = sumGrid;
            stack.Children.Add(_activeSummaryCard);

            // 3. Hardware Machine Fingerprint Row + Copy Button
            Border hwCard = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(14, 10, 14, 10),
                Margin = new Thickness(0, 12, 0, 0)
            };
            StackPanel hwStack = new StackPanel();
            hwStack.Children.Add(new TextBlock
            {
                Text = "Hardware Machine Fingerprint (Provide this Machine ID when purchasing or renewing an annual key)",
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = WidgetTheme.BrushTextSecondary
            });

            Grid hwRow = new Grid { Margin = new Thickness(0, 6, 0, 0) };
            hwRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hwRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _hwFingerprintBox = new TextBox
            {
                Text = PqcLicenseManager.GetLocalHardwareFingerprint(),
                IsReadOnly = true,
                Height = 34,
                VerticalContentAlignment = VerticalAlignment.Center,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 12.5,
                FontWeight = FontWeights.SemiBold,
                Background = LocalPanelBg,
                Foreground = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 0, 10, 0)
            };
            SetColumn(_hwFingerprintBox, 0);
            hwRow.Children.Add(_hwFingerprintBox);

            _copyHwBtn = MakeSleekActionButton("Copy Machine ID", WidgetTheme.BrushCardBg, WidgetTheme.BrushTextPrimary, WidgetTheme.BrushBorderBright, 34);
            _copyHwBtn.Margin = new Thickness(8, 0, 0, 0);
            _copyHwBtn.Click += delegate
            {
                try
                {
                    Clipboard.SetText(_hwFingerprintBox.Text ?? "");
                    SetFeedback("Copied Machine ID to clipboard.", false);
                }
                catch { }
            };
            SetColumn(_copyHwBtn, 1);
            hwRow.Children.Add(_copyHwBtn);

            hwStack.Children.Add(hwRow);
            hwCard.Child = hwStack;
            stack.Children.Add(hwCard);

            // 4. License Entry Form (Customer ID, Access Tier, Expiration Date, PQC Key)
            Border formCard = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(14, 12, 14, 12),
                Margin = new Thickness(0, 12, 0, 0)
            };
            StackPanel formStack = new StackPanel();

            Grid topFieldsGrid = new Grid();
            topFieldsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.95, GridUnitType.Star) });
            topFieldsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            topFieldsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.45, GridUnitType.Star) });
            topFieldsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            topFieldsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.0, GridUnitType.Star) });

            _customerIdBox = CreateInputField(topFieldsGrid, 0, "Customer ID", "");
            _tierBox = CreateInputField(topFieldsGrid, 2, "Access Tier (STANDARD / PRO / ENTERPRISE)", "");
            _expirationBox = CreateInputField(topFieldsGrid, 4, "Expiration Date (YYYY-MM-DD)", "");
            formStack.Children.Add(topFieldsGrid);

            Grid keyHeaderRow = new Grid { Margin = new Thickness(0, 10, 0, 4) };
            keyHeaderRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            keyHeaderRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            keyHeaderRow.Children.Add(new TextBlock
            {
                Text = "Post-Quantum License Key (WSPC1-... or .wspclic bundle)",
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = WidgetTheme.BrushTextSecondary,
                VerticalAlignment = VerticalAlignment.Center
            });

            Button loadFileBtn = MakeSleekActionButton("Load .wspclic File...", WidgetTheme.BrushCardBg, WidgetTheme.BrushCyan, WidgetTheme.BrushBorderBright, 28);
            loadFileBtn.Click += OnLoadLicenseFileClicked;
            SetColumn(loadFileBtn, 1);
            keyHeaderRow.Children.Add(loadFileBtn);
            formStack.Children.Add(keyHeaderRow);

            _licenseKeyBox = new TextBox
            {
                Height = 76,
                AcceptsReturn = true,
                TextWrapping = TextWrapping.Wrap,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.5,
                Background = LocalPanelBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 6, 8, 6)
            };
            _licenseKeyBox.TextChanged += OnLicenseKeyTextChangedTryAutofill;
            formStack.Children.Add(_licenseKeyBox);

            // Tier Comparison Legend (Compact 1-line rows)
            Border tierLegend = new Border
            {
                Background = LocalPanelBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(10, 7, 10, 7),
                Margin = new Thickness(0, 10, 0, 0)
            };
            StackPanel legStack = new StackPanel();
            legStack.Children.Add(MakeLegendLine("STANDARD   ", "Core Kernel WFP Firewall, Live/LAN/Blocked/Allowlist/Ignored/Logging & Policies"));
            legStack.Children.Add(MakeLegendLine("PRO        ", "Adds Network & Local Forensics, Data Tracker, Forensic Heatmaps & .docx/.html Reports"));
            legStack.Children.Add(MakeLegendLine("ENTERPRISE ", "Adds AI/LLM Analysis Deck & Local GGUF, Threat Vault/Tripwires/Port Traps & Discord/Alerts"));
            tierLegend.Child = legStack;
            formStack.Children.Add(tierLegend);

            // Action Row
            Grid actionRow = new Grid { Margin = new Thickness(0, 12, 0, 0) };
            actionRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            actionRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _feedbackText = new TextBlock
            {
                Text = "",
                FontSize = 12,
                Foreground = WidgetTheme.BrushTextSecondary,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 12, 0),
                TextWrapping = TextWrapping.Wrap
            };
            SetColumn(_feedbackText, 0);
            actionRow.Children.Add(_feedbackText);

            _activateBtn = MakeSleekActionButton(
                _isFullLockOverlay ? "Activate & Unlock WinSecurePC" : "Activate / Renew License",
                WidgetTheme.BrushCyan,
                LocalBtnDarkFg,
                WidgetTheme.BrushCyan,
                35);
            _activateBtn.Click += OnActivateClicked;
            SetColumn(_activateBtn, 1);
            actionRow.Children.Add(_activateBtn);

            formStack.Children.Add(actionRow);
            formCard.Child = formStack;
            stack.Children.Add(formCard);

            outer.Child = stack;
            return outer;
        }

        public void SyncFromLicenseStatus(LicenseStatusSnapshotDto lic)
        {
            if (lic == null) return;

            if (!string.IsNullOrEmpty(lic.HardwareFingerprint))
            {
                _hwFingerprintBox.Text = lic.HardwareFingerprint;
            }

            if (lic.IsLicensed)
            {
                _statusPillText.Text = lic.TierName + " · ACTIVE";
                _statusPillText.Foreground = WidgetTheme.BrushEmerald;
                _statusPillBorder.BorderBrush = WidgetTheme.BrushEmerald;

                _activeSummaryCard.Visibility = Visibility.Visible;
                _activeCustomerVal.Text = string.IsNullOrEmpty(lic.CustomerId) ? "—" : lic.CustomerId;
                _activeTierVal.Text = lic.TierName;
                _activeTierVal.Foreground = WidgetTheme.BrushEmerald;
                _activeExpiryVal.Text = lic.DaysRemaining > 0
                    ? string.Format(CultureInfo.InvariantCulture, "{0} UTC ({1} days left)", lic.ExpirationUtcDate, lic.DaysRemaining)
                    : lic.ExpirationUtcDate;
                _activeCryptoVal.Text = "ML-DSA-87 Verified";
            }
            else if (lic.IsExpired)
            {
                _headlineText.Text = "Annual WinSecurePC License Expired — Renewal Required";
                _statusPillText.Text = "EXPIRED · LOCKED";
                _statusPillText.Foreground = WidgetTheme.BrushCrimsonBright;
                _statusPillBorder.BorderBrush = WidgetTheme.BrushCrimsonBright;

                _activeSummaryCard.Visibility = Visibility.Visible;
                _activeCustomerVal.Text = string.IsNullOrEmpty(lic.CustomerId) ? "—" : lic.CustomerId;
                _activeTierVal.Text = lic.TierName + " (EXPIRED)";
                _activeTierVal.Foreground = WidgetTheme.BrushCrimsonBright;
                _activeExpiryVal.Text = lic.ExpirationUtcDate + " UTC (0 days remaining)";
                _activeCryptoVal.Text = "Renewal Required";
            }
            else
            {
                if (_isFullLockOverlay)
                {
                    _headlineText.Text = "Post-Quantum License Activation Required";
                }
                _statusPillText.Text = "UNLICENSED · LOCKED";
                _statusPillText.Foreground = WidgetTheme.BrushAmber;
                _statusPillBorder.BorderBrush = WidgetTheme.BrushAmber;
                _activeSummaryCard.Visibility = _isFullLockOverlay ? Visibility.Collapsed : Visibility.Visible;
                _activeCustomerVal.Text = "—";
                _activeTierVal.Text = "UNLICENSED";
                _activeTierVal.Foreground = WidgetTheme.BrushAmber;
                _activeExpiryVal.Text = "—";
                _activeCryptoVal.Text = "Awaiting Activation";
            }
        }

        private void OnLoadLicenseFileClicked(object sender, RoutedEventArgs e)
        {
            Microsoft.Win32.OpenFileDialog dlg = new Microsoft.Win32.OpenFileDialog
            {
                Title = "Select WinSecurePC Post-Quantum License File",
                Filter = "WinSecurePC License (*.wspclic;*.json;*.txt)|*.wspclic;*.json;*.txt|All Files (*.*)|*.*"
            };
            if (dlg.ShowDialog() == true && !string.IsNullOrEmpty(dlg.FileName))
            {
                try
                {
                    FileInfo fi = new FileInfo(dlg.FileName);
                    if (fi.Length > 256 * 1024)
                    {
                        SetFeedback("Selected file exceeds 256 KB license size cap.", true);
                        return;
                    }
                    string raw = File.ReadAllText(dlg.FileName);
                    LicenseActivationRequestDto dto;
                    if (PqcLicenseManager.TryParseLicenseBundleText(raw, out dto) && dto != null)
                    {
                        if (!string.IsNullOrEmpty(dto.CustomerId)) _customerIdBox.Text = dto.CustomerId.Trim();
                        if (!string.IsNullOrEmpty(dto.Tier)) _tierBox.Text = dto.Tier.Trim();
                        if (!string.IsNullOrEmpty(dto.ExpirationUtc)) _expirationBox.Text = dto.ExpirationUtc.Trim();
                        _licenseKeyBox.Text = (dto.LicenseKey ?? "").Trim();
                        SetFeedback("Loaded license bundle from " + Path.GetFileName(dlg.FileName) + ". Click Activate to verify and apply.", false);
                    }
                    else
                    {
                        _licenseKeyBox.Text = raw.Trim();
                        SetFeedback("Loaded raw license key text. Fill Customer ID, Tier, and Expiration Date if not already entered.", false);
                    }
                }
                catch (Exception ex)
                {
                    SetFeedback("Could not read license file: " + ex.Message, true);
                }
            }
        }

        private void OnLicenseKeyTextChangedTryAutofill(object sender, TextChangedEventArgs e)
        {
            string raw = (_licenseKeyBox.Text ?? "").Trim();
            if (raw.StartsWith("{", StringComparison.Ordinal) && raw.EndsWith("}", StringComparison.Ordinal))
            {
                LicenseActivationRequestDto dto;
                if (PqcLicenseManager.TryParseLicenseBundleText(raw, out dto) && dto != null)
                {
                    if (!string.IsNullOrEmpty(dto.CustomerId)) _customerIdBox.Text = dto.CustomerId.Trim();
                    if (!string.IsNullOrEmpty(dto.Tier)) _tierBox.Text = dto.Tier.Trim();
                    if (!string.IsNullOrEmpty(dto.ExpirationUtc)) _expirationBox.Text = dto.ExpirationUtc.Trim();
                    _licenseKeyBox.Text = (dto.LicenseKey ?? "").Trim();
                }
            }
        }

        private void OnActivateClicked(object sender, RoutedEventArgs e)
        {
            if (_onSubmitActivation == null) return;

            string cust = (_customerIdBox.Text ?? "").Trim();
            string tier = (_tierBox.Text ?? "").Trim();
            string exp = (_expirationBox.Text ?? "").Trim();
            string key = (_licenseKeyBox.Text ?? "").Trim();

            if (string.IsNullOrEmpty(cust) || string.IsNullOrEmpty(tier) || string.IsNullOrEmpty(exp) || string.IsNullOrEmpty(key))
            {
                SetFeedback("Please complete Customer ID, Access Tier, Expiration Date, and Post-Quantum License Key.", true);
                return;
            }

            _activateBtn.IsEnabled = false;
            SetFeedback("Verifying NIST FIPS 204 ML-DSA-87 Post-Quantum signature...", false);

            try
            {
                IpcResponse resp = _onSubmitActivation(cust, tier, exp, key);
                if (resp != null && resp.Ok)
                {
                    _licenseKeyBox.Text = "";
                    if (resp.LicenseStatus != null)
                    {
                        SyncFromLicenseStatus(resp.LicenseStatus);
                    }
                    SetFeedback(resp.Message ?? "License verified and activated.", false);
                }
                else
                {
                    string err = (resp != null && !string.IsNullOrEmpty(resp.Message))
                        ? resp.Message
                        : "License activation failed.";
                    SetFeedback(err, true);
                }
            }
            finally
            {
                _activateBtn.IsEnabled = true;
            }
        }

        public void SetFeedback(string text, bool isError)
        {
            if (_feedbackText == null) return;
            _feedbackText.Text = text ?? "";
            _feedbackText.Foreground = isError ? WidgetTheme.BrushCrimsonBright : WidgetTheme.BrushEmerald;
        }

        private static TextBlock AddKvCell(Grid g, int row, int col, string label, string value)
        {
            StackPanel sp = new StackPanel { Margin = new Thickness(0, row == 0 ? 0 : 8, 12, 0) };
            sp.Children.Add(new TextBlock
            {
                Text = label,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 10,
                FontWeight = FontWeights.Bold,
                Foreground = WidgetTheme.BrushTextMuted
            });
            TextBlock valTb = new TextBlock
            {
                Text = value,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 12.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = WidgetTheme.BrushTextPrimary,
                Margin = new Thickness(0, 2, 0, 0),
                TextWrapping = TextWrapping.NoWrap,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            sp.Children.Add(valTb);
            SetRow(sp, row);
            SetColumn(sp, col);
            g.Children.Add(sp);
            return valTb;
        }

        private static TextBox CreateInputField(Grid parent, int col, string caption, string initial)
        {
            StackPanel sp = new StackPanel();
            sp.Children.Add(new TextBlock
            {
                Text = caption,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = WidgetTheme.BrushTextSecondary,
                Margin = new Thickness(0, 0, 0, 4),
                TextWrapping = TextWrapping.NoWrap,
                TextTrimming = TextTrimming.CharacterEllipsis
            });
            TextBox tb = new TextBox
            {
                Text = initial ?? "",
                Height = 34,
                VerticalContentAlignment = VerticalAlignment.Center,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 12.5,
                Background = LocalPanelBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(9, 0, 9, 0)
            };
            sp.Children.Add(tb);
            SetColumn(sp, col);
            parent.Children.Add(sp);
            return tb;
        }

        private static StackPanel MakeLegendLine(string tierTag, string desc)
        {
            StackPanel row = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 1.5, 0, 1.5) };
            row.Children.Add(new TextBlock
            {
                Text = tierTag,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11,
                FontWeight = FontWeights.Bold,
                Foreground = WidgetTheme.BrushCyan
            });
            row.Children.Add(new TextBlock
            {
                Text = desc,
                FontSize = 11.3,
                Foreground = WidgetTheme.BrushTextMuted,
                TextWrapping = TextWrapping.NoWrap,
                TextTrimming = TextTrimming.CharacterEllipsis
            });
            return row;
        }

        private static Button MakeSleekActionButton(string label, Brush bg, Brush fg, Brush borderBrush, double height)
        {
            Button b = new Button
            {
                Content = label,
                Height = height,
                Padding = new Thickness(14, 0, 14, 0),
                Background = bg,
                Foreground = fg,
                BorderBrush = borderBrush,
                BorderThickness = new Thickness(1),
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
                Cursor = Cursors.Hand
            };

            ControlTemplate tpl = new ControlTemplate(typeof(Button));
            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            bd.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            bd.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(5));
            bd.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));

            FrameworkElementFactory cp = new FrameworkElementFactory(typeof(ContentPresenter));
            cp.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            cp.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            bd.AppendChild(cp);
            tpl.VisualTree = bd;

            Trigger dis = new Trigger { Property = UIElement.IsEnabledProperty, Value = false };
            dis.Setters.Add(new Setter(UIElement.OpacityProperty, 0.5));
            tpl.Triggers.Add(dis);

            b.Template = tpl;
            return b;
        }
    }
}
