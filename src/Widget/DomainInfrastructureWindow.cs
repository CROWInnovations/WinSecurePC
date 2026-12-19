using System;
using System.IO;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shell;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    public sealed class DomainInfrastructureWindow : Window
    {
        private readonly string _initialDomain;
        private readonly string _initialIp;
        private readonly string _countryCode;

        private Border _outerBorder;
        private TextBlock _statusBadgeText;
        private Border _statusBadgeBorder;
        private TextBox _domainInput;
        private TextBlock _layer1Body;
        private TextBlock _layer2Body;
        private TextBlock _layer3Body;
        private DomainInfrastructureProfile _currentProfile;

        public DomainInfrastructureWindow(
            Window owner,
            string domain,
            string remoteIp,
            string countryCode,
            DomainInfrastructureProfile preloadedProfile = null)
        {
            Owner = owner;
            _initialDomain = DomainInfrastructureResolver.SanitizeDomainHostname(domain);
            _initialIp = DomainInfrastructureResolver.SanitizeIpLiteral(remoteIp);
            _countryCode = countryCode ?? "";

            string targetLbl = !string.IsNullOrEmpty(_initialDomain) ? _initialDomain : _initialIp;
            Title = "3-Layer Domain, DNS & Web Hosting Infrastructure — " + targetLbl;
            Width = 730;
            Height = 535;
            MinWidth = 600;
            MinHeight = 440;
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

            BuildUi();

            if (preloadedProfile != null)
            {
                ApplyProfile(preloadedProfile);
            }
            else
            {
                ApplyProfile(DomainInfrastructureResolver.GetFastOrQueueAsync(_initialDomain, _initialIp));
                RunLiveLookupAsync(_initialDomain, _initialIp);
            }
        }

        private void BuildUi()
        {
            _outerBorder = new Border
            {
                Background = WidgetTheme.BrushWindowBg,
                BorderBrush = WidgetTheme.BrushRoyalPurpleOutline,
                BorderThickness = new Thickness(2.0),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(14, 12, 14, 12)
            };

            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 0: Title bar
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 1: Target input & refresh
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // 2: 3-Layer Cards
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // 3: Bottom actions

            // Row 0: Draggable Header
            Grid hdr = new Grid { Margin = new Thickness(0, 0, 0, 10), Background = Brushes.Transparent };
            hdr.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (e.LeftButton == MouseButtonState.Pressed)
                {
                    try { DragMove(); } catch { }
                }
            };
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel titleCol = new StackPanel();
            titleCol.Children.Add(WidgetTheme.MakeSingleLineText(
                "🌐 3-LAYER DOMAIN, AUTHORITATIVE DNS & WEB HOSTING INFRASTRUCTURE",
                12.4,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontUi));
            titleCol.Children.Add(WidgetTheme.MakeSingleLineText(
                "Layer 1: Registration (WHOIS / RDAP)  ·  Layer 2: Authoritative DNS (NS)  ·  Layer 3: Web Hosting (A / AAAA & CDN Proxy)",
                10.2,
                FontWeights.SemiBold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono));
            Grid.SetColumn(titleCol, 0);
            hdr.Children.Add(titleCol);

            _statusBadgeText = WidgetTheme.MakeSingleLineText("RESOLVING...", 10.0, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            _statusBadgeBorder = new Border
            {
                Background = WidgetTheme.BrushEmeraldDim,
                BorderBrush = WidgetTheme.BrushEmerald,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2, 8, 2),
                Margin = new Thickness(8, 0, 8, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = _statusBadgeText
            };
            Grid.SetColumn(_statusBadgeBorder, 1);
            hdr.Children.Add(_statusBadgeBorder);

            Button closeTopBtn = WidgetTheme.MakeTacticalButton("✕", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            closeTopBtn.Click += delegate { Close(); };
            Grid.SetColumn(closeTopBtn, 2);
            hdr.Children.Add(closeTopBtn);
            Grid.SetRow(hdr, 0);
            root.Children.Add(hdr);

            // Row 1: Query Bar
            Border qBar = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 0, 0, 10)
            };
            Grid qGrid = new Grid();
            qGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            qGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            qGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock qLbl = WidgetTheme.MakeSingleLineText("Domain / IP Target: ", 11.0, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            qLbl.VerticalAlignment = VerticalAlignment.Center;
            qLbl.Margin = new Thickness(0, 0, 8, 0);
            Grid.SetColumn(qLbl, 0);
            qGrid.Children.Add(qLbl);

            string initTxt = !string.IsNullOrEmpty(_initialDomain)
                ? (!string.IsNullOrEmpty(_initialIp) ? (_initialDomain + " (" + _initialIp + ")") : _initialDomain)
                : _initialIp;
            _domainInput = new TextBox
            {
                Text = initTxt,
                MinHeight = 27,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 3, 8, 3),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.4,
                VerticalContentAlignment = VerticalAlignment.Center
            };
            WidgetTheme.HardenTextInput(_domainInput, 256);
            _domainInput.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Enter)
                {
                    e.Handled = true;
                    TriggerManualRefresh();
                }
            };
            Grid.SetColumn(_domainInput, 1);
            qGrid.Children.Add(_domainInput);

            Button queryBtn = WidgetTheme.MakeTacticalButton("↻ Analyze 3 Layers", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(10, 3, 10, 3));
            queryBtn.Margin = new Thickness(8, 0, 0, 0);
            queryBtn.Click += delegate { TriggerManualRefresh(); };
            Grid.SetColumn(queryBtn, 2);
            qGrid.Children.Add(queryBtn);
            qBar.Child = qGrid;
            Grid.SetRow(qBar, 1);
            root.Children.Add(qBar);

            // Row 2: Scrollable 3-Layer Cards
            StackPanel cardsStack = new StackPanel();
            cardsStack.Children.Add(BuildLayerCard(
                "1. DOMAIN REGISTRATION (WHOIS / RDAP — REGISTRAR, CITY / STATE & COUNTRY)",
                WidgetTheme.BrushEmerald,
                out _layer1Body));
            cardsStack.Children.Add(BuildLayerCard(
                "2. AUTHORITATIVE DNS (NS RECORDS, PROVIDER / ASN, CITY / STATE & COUNTRY)",
                WidgetTheme.BrushCyan,
                out _layer2Body));
            cardsStack.Children.Add(BuildLayerCard(
                "3. WEB HOSTING (A / AAAA RECORDS, CITY / STATE, COUNTRY & REVERSE PROXY / CDN)",
                WidgetTheme.BrushAmberBright,
                out _layer3Body));

            ScrollViewer scroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Content = cardsStack
            };
            Grid.SetRow(scroll, 2);
            root.Children.Add(scroll);

            // Row 3: Bottom Buttons
            Grid footer = new Grid { Margin = new Thickness(0, 10, 0, 0) };
            footer.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            footer.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel leftBtns = new StackPanel { Orientation = Orientation.Horizontal };
            Button copyBtn = WidgetTheme.MakeTacticalButton("📋 Copy Full 3-Layer Report", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 4, 10, 4));
            copyBtn.Margin = new Thickness(0, 0, 8, 0);
            copyBtn.Click += delegate
            {
                if (_currentProfile != null)
                {
                    try { Clipboard.SetText(_currentProfile.BuildFullThreeLayerReportText()); } catch { }
                }
            };
            leftBtns.Children.Add(copyBtn);

            Button extWhoisBtn = WidgetTheme.MakeTacticalButton("Open External WHOIS ↗", WidgetTheme.BrushCyan, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(10, 4, 10, 4));
            extWhoisBtn.Click += delegate
            {
                string ipOut;
                string url;
                string ipCandidate = (_currentProfile != null && !string.IsNullOrEmpty(_currentProfile.ObservedIp)) ? _currentProfile.ObservedIp : _initialIp;
                if (WhoisLookupHelper.TryBuildWhoisLookupUrl(ipCandidate, null, _countryCode, out ipOut, out url))
                {
                    try
                    {
                        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo { FileName = url, UseShellExecute = true });
                    }
                    catch { }
                }
            };
            leftBtns.Children.Add(extWhoisBtn);
            Grid.SetColumn(leftBtns, 0);
            footer.Children.Add(leftBtns);

            Button closeBtn = WidgetTheme.MakeTacticalButton("Close", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(14, 4, 14, 4));
            closeBtn.Click += delegate { Close(); };
            Grid.SetColumn(closeBtn, 1);
            footer.Children.Add(closeBtn);
            Grid.SetRow(footer, 3);
            root.Children.Add(footer);

            _outerBorder.Child = root;
            Content = _outerBorder;
        }

        private static Border BuildLayerCard(string title, Brush accentBrush, out TextBlock bodyText)
        {
            Border card = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 9, 12, 9),
                Margin = new Thickness(0, 0, 0, 8)
            };
            StackPanel sp = new StackPanel();
            sp.Children.Add(WidgetTheme.MakeSingleLineText(title, 10.8, FontWeights.Bold, accentBrush, WidgetTheme.FontMono));
            bodyText = new TextBlock
            {
                Text = "Resolving...",
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.2,
                Foreground = WidgetTheme.BrushTextPrimary,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 5, 0, 0)
            };
            sp.Children.Add(bodyText);
            card.Child = sp;
            return card;
        }

        private void TriggerManualRefresh()
        {
            string raw = (_domainInput.Text ?? "").Trim();
            string dom = raw;
            string ip = _initialIp;
            int paren = raw.IndexOf('(');
            if (paren > 0)
            {
                dom = raw.Substring(0, paren).Trim();
                int close = raw.IndexOf(')', paren);
                if (close > paren + 1) ip = raw.Substring(paren + 1, close - paren - 1).Trim();
            }
            string cleanDom = DomainInfrastructureResolver.SanitizeDomainHostname(dom);
            string cleanIp = DomainInfrastructureResolver.SanitizeIpLiteral(string.IsNullOrEmpty(cleanDom) ? raw : ip);
            RunLiveLookupAsync(cleanDom, cleanIp);
        }

        private void RunLiveLookupAsync(string dom, string ip)
        {
            _statusBadgeText.Text = "QUERYING RDAP & DNS...";
            _statusBadgeText.Foreground = WidgetTheme.BrushCyan;
            _statusBadgeBorder.BorderBrush = WidgetTheme.BrushCyan;
            _statusBadgeBorder.Background = WidgetTheme.BrushCyanDim;

            ThreadPool.QueueUserWorkItem(delegate
            {
                DomainInfrastructureProfile resolved = DomainInfrastructureResolver.ResolveDeepBlocking(dom, ip, 4200);
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    ApplyProfile(resolved);
                }));
            });
        }

        public void ApplyProfile(DomainInfrastructureProfile p)
        {
            if (p == null) return;
            _currentProfile = p;

            if (p.IsBehindReverseProxyOrCdn)
            {
                _statusBadgeText.Text = "CDN / REVERSE PROXY (" + (p.ReverseProxyOrCdnName ?? "EDGE").ToUpperInvariant() + ")";
                _statusBadgeText.Foreground = WidgetTheme.BrushAmberBright;
                _statusBadgeBorder.BorderBrush = WidgetTheme.BrushAmber;
                _statusBadgeBorder.Background = WidgetTheme.BrushAmberDim;
            }
            else if (p.IsCompleteLiveLookup)
            {
                _statusBadgeText.Text = p.IsPrivateOrLocal ? "PRIVATE LAN" : "DIRECT ORIGIN VERIFIED";
                _statusBadgeText.Foreground = WidgetTheme.BrushEmerald;
                _statusBadgeBorder.BorderBrush = WidgetTheme.BrushEmerald;
                _statusBadgeBorder.Background = WidgetTheme.BrushEmeraldDim;
            }

            // Layer 1
            if (p.IsPrivateOrLocal)
            {
                _layer1Body.Text = "Private LAN / RFC1918 Local Endpoint (Not registered in public ICANN RDAP/WHOIS).";
            }
            else if (string.IsNullOrEmpty(p.RegistrableApexDomain))
            {
                _layer1Body.Text = "Direct IP Connection (No domain name observed on socket).";
            }
            else
            {
                string reg = !string.IsNullOrEmpty(p.RegistrarName) ? p.RegistrarName : (p.IsCompleteLiveLookup ? "UNRATED / Not Published" : "Querying RDAP...");
                string org = !string.IsNullOrEmpty(p.RegistrantOrg) ? p.RegistrantOrg : (p.IsCompleteLiveLookup ? "REDACTED FOR PRIVACY" : "Querying...");
                string regCs = p.FormatRegistrantCityState();
                string locDisplay = !string.IsNullOrEmpty(regCs)
                    ? (regCs + (!string.IsNullOrEmpty(p.RegistrantCountry) ? (" [" + p.RegistrantCountry + "]") : ""))
                    : (!string.IsNullOrEmpty(p.RegistrantCountry) ? p.RegistrantCountry : (p.IsCompleteLiveLookup ? "Not Published / Privacy Redacted" : "Querying..."));
                string created = !string.IsNullOrEmpty(p.CreatedDate) ? p.CreatedDate : "—";
                string expires = !string.IsNullOrEmpty(p.ExpirationDate) ? p.ExpirationDate : "—";
                _layer1Body.Text = string.Format(
                    "Apex Domain:      {0}\nRegistrar:        {1}\nRegistrant Org:   {2}\nRegistered Loc:   {3}\nCreated / Expiry: {4}  ->  {5}",
                    p.RegistrableApexDomain, reg, org, locDisplay, created, expires);
            }

            // Layer 2
            if (p.IsPrivateOrLocal)
            {
                _layer2Body.Text = "Local LAN / Gateway DNS Resolver (No public NS records).";
            }
            else if (p.AuthoritativeNameservers != null && p.AuthoritativeNameservers.Count > 0)
            {
                System.Text.StringBuilder sb2 = new System.Text.StringBuilder();
                for (int i = 0; i < p.AuthoritativeNameservers.Count; i++)
                {
                    AuthoritativeNsEntry ns = p.AuthoritativeNameservers[i];
                    if (ns == null) continue;
                    if (sb2.Length > 0) sb2.AppendLine();
                    string ips = !string.IsNullOrEmpty(ns.ResolvedIpv4)
                        ? (!string.IsNullOrEmpty(ns.ResolvedIpv6) ? (ns.ResolvedIpv4 + " / " + ns.ResolvedIpv6) : ns.ResolvedIpv4)
                        : (!string.IsNullOrEmpty(ns.ResolvedIpv6) ? ns.ResolvedIpv6 : "Unresolved");
                    string prov = !string.IsNullOrEmpty(ns.ProviderOrg) ? ns.ProviderOrg : "DNS Provider";
                    string loc = !string.IsNullOrEmpty(ns.CityOrRegion)
                        ? (ns.CityOrRegion + (!string.IsNullOrEmpty(ns.CountryCode) ? (" [" + ns.CountryCode + "]") : ""))
                        : (!string.IsNullOrEmpty(ns.CountryName) ? (ns.CountryName + " [" + ns.CountryCode + "]") : (!string.IsNullOrEmpty(ns.CountryCode) ? ns.CountryCode : "UNRATED"));
                    sb2.AppendFormat("• {0}  ->  {1}  |  {2}  |  {3}", ns.NameserverHost, ips, prov, loc);
                }
                _layer2Body.Text = sb2.ToString();
            }
            else
            {
                _layer2Body.Text = string.IsNullOrEmpty(p.RegistrableApexDomain)
                    ? "Direct IP socket (No domain NS delegation)."
                    : (p.IsCompleteLiveLookup ? "No authoritative NS records returned." : "Querying authoritative NS records...");
            }

            // Layer 3
            System.Text.StringBuilder sb3 = new System.Text.StringBuilder();
            if (!string.IsNullOrEmpty(p.CnameTarget))
            {
                sb3.AppendLine("CNAME Alias: " + p.CnameTarget);
            }
            if (p.HostingRecords != null && p.HostingRecords.Count > 0)
            {
                for (int i = 0; i < p.HostingRecords.Count; i++)
                {
                    WebHostingIpEntry h = p.HostingRecords[i];
                    if (h == null) continue;
                    if (i > 0) sb3.AppendLine();
                    string loc = !string.IsNullOrEmpty(h.CityOrRegion)
                        ? (h.CityOrRegion + " [" + h.CountryCode + "]")
                        : (!string.IsNullOrEmpty(h.CountryName) ? (h.CountryName + " [" + h.CountryCode + "]") : (!string.IsNullOrEmpty(h.CountryCode) ? h.CountryCode : "UNRATED"));
                    string org = !string.IsNullOrEmpty(h.HostingOrg) ? h.HostingOrg : "UNRATED";
                    string cdn = h.IsReverseProxyOrCdn
                        ? ("Reverse Proxy / CDN (" + (!string.IsNullOrEmpty(h.CdnProviderName) ? h.CdnProviderName : "Edge") + " — Masks Origin)")
                        : "Direct Origin Hosting";
                    sb3.AppendFormat("• [{0}] {1}  ->  {2}  |  {3}  |  {4}", h.RecordType, h.IpAddress, org, loc, cdn);
                }
            }
            else
            {
                sb3.Append(p.WebHostingSummary);
            }
            _layer3Body.Text = sb3.ToString();
        }
    }
}
