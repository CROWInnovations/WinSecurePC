using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    public sealed class GlobeConnectionPoint
    {
        public string Id { get; set; }
        public string Domain { get; set; }
        public string RemoteIp { get; set; }
        public int RemotePort { get; set; }
        public string Protocol { get; set; }
        public string Verdict { get; set; } // ALLOWED, LOGGED, BLOCKED
        public bool IsBlocked { get; set; }
        public bool IsLogged { get; set; }
        public int Pid { get; set; }
        public string ProcessName { get; set; }
        public string ExecutablePath { get; set; }
        public string CountryCode { get; set; }
        public string CountryName { get; set; }
        public string City { get; set; }
        public string Region { get; set; }
        public double Longitude { get; set; }
        public double Latitude { get; set; }
        public bool IsCountryCentroidFallback { get; set; }
        public long TotalBytes { get; set; }
        public int CalloutCount { get; set; }
        public string TimestampDisplay { get; set; }

        public GlobeConnectionPoint()
        {
            Id = "";
            Domain = "";
            RemoteIp = "";
            Protocol = "TCP";
            Verdict = "ALLOWED";
            ProcessName = "";
            ExecutablePath = "";
            CountryCode = "";
            CountryName = "";
            City = "";
            Region = "";
            TimestampDisplay = "";
        }

        public string PrimaryTargetLabel
        {
            get
            {
                if (!string.IsNullOrEmpty(Domain) && Domain != "—")
                {
                    return RemotePort > 0 ? (Domain + ":" + RemotePort.ToString(CultureInfo.InvariantCulture)) : Domain;
                }
                if (!string.IsNullOrEmpty(RemoteIp))
                {
                    return RemotePort > 0 ? (RemoteIp + ":" + RemotePort.ToString(CultureInfo.InvariantCulture)) : RemoteIp;
                }
                return !string.IsNullOrEmpty(City) ? City : CountryCode;
            }
        }

        private static readonly Dictionary<string, string> StateProvinceAbbrevMap =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                { "Alabama", "AL" }, { "Alaska", "AK" }, { "Arizona", "AZ" }, { "Arkansas", "AR" },
                { "California", "CA" }, { "Colorado", "CO" }, { "Connecticut", "CT" }, { "Delaware", "DE" },
                { "District of Columbia", "DC" }, { "Florida", "FL" }, { "Georgia", "GA" }, { "Hawaii", "HI" },
                { "Idaho", "ID" }, { "Illinois", "IL" }, { "Indiana", "IN" }, { "Iowa", "IA" },
                { "Kansas", "KS" }, { "Kentucky", "KY" }, { "Louisiana", "LA" }, { "Maine", "ME" },
                { "Maryland", "MD" }, { "Massachusetts", "MA" }, { "Michigan", "MI" }, { "Minnesota", "MN" },
                { "Mississippi", "MS" }, { "Missouri", "MO" }, { "Montana", "MT" }, { "Nebraska", "NE" },
                { "Nevada", "NV" }, { "New Hampshire", "NH" }, { "New Jersey", "NJ" }, { "New Mexico", "NM" },
                { "New York", "NY" }, { "North Carolina", "NC" }, { "North Dakota", "ND" }, { "Ohio", "OH" },
                { "Oklahoma", "OK" }, { "Oregon", "OR" }, { "Pennsylvania", "PA" }, { "Rhode Island", "RI" },
                { "South Carolina", "SC" }, { "South Dakota", "SD" }, { "Tennessee", "TN" }, { "Texas", "TX" },
                { "Utah", "UT" }, { "Vermont", "VT" }, { "Virginia", "VA" }, { "Washington", "WA" },
                { "West Virginia", "WV" }, { "Wisconsin", "WI" }, { "Wyoming", "WY" },
                { "Alberta", "AB" }, { "British Columbia", "BC" }, { "Manitoba", "MB" }, { "New Brunswick", "NB" },
                { "Newfoundland and Labrador", "NL" }, { "Nova Scotia", "NS" }, { "Ontario", "ON" },
                { "Prince Edward Island", "PE" }, { "Quebec", "QC" }, { "Saskatchewan", "SK" }
            };

        public string FormatFullCityState(DomainInfrastructureProfile infra)
        {
            string c = (City ?? "").Trim();
            string r = (Region ?? "").Trim();
            if (!string.IsNullOrEmpty(c) && !string.IsNullOrEmpty(r) &&
                !string.Equals(c, r, StringComparison.OrdinalIgnoreCase))
            {
                return c + ", " + r;
            }
            if (!string.IsNullOrEmpty(c))
            {
                if (infra != null && infra.HostingRecords != null)
                {
                    for (int i = 0; i < infra.HostingRecords.Count; i++)
                    {
                        WebHostingIpEntry h = infra.HostingRecords[i];
                        if (h != null && !string.IsNullOrEmpty(h.CityOrRegion) &&
                            (string.IsNullOrEmpty(CountryCode) || string.IsNullOrEmpty(h.CountryCode) ||
                             string.Equals(CountryCode, h.CountryCode, StringComparison.OrdinalIgnoreCase)) &&
                            h.CityOrRegion.StartsWith(c + ",", StringComparison.OrdinalIgnoreCase))
                        {
                            return h.CityOrRegion;
                        }
                    }
                }
                return c;
            }
            if (!string.IsNullOrEmpty(r)) return r;

            // Only fall back to DomainInfrastructureProfile city/state when this pin's coordinates actually sit at a resolved city/state
            // (never mislabel a country-centroid fallback pin with a coastal city name!)
            if (!IsCountryCentroidFallback && infra != null && !infra.IsPrivateOrLocal)
            {
                if (infra.HostingRecords != null)
                {
                    for (int i = 0; i < infra.HostingRecords.Count; i++)
                    {
                        WebHostingIpEntry h = infra.HostingRecords[i];
                        if (h != null && !string.IsNullOrEmpty(h.CityOrRegion) &&
                            (string.IsNullOrEmpty(CountryCode) || string.IsNullOrEmpty(h.CountryCode) ||
                             string.Equals(CountryCode, h.CountryCode, StringComparison.OrdinalIgnoreCase)))
                        {
                            return h.CityOrRegion;
                        }
                    }
                }
                string regCs = infra.FormatRegistrantCityState();
                if (!string.IsNullOrEmpty(regCs) &&
                    (string.IsNullOrEmpty(CountryCode) || string.IsNullOrEmpty(infra.RegistrantCountry) ||
                     string.Equals(CountryCode, infra.RegistrantCountry, StringComparison.OrdinalIgnoreCase)))
                {
                    return regCs;
                }
            }
            return "";
        }

        public string FormatCompactMapPinLabel(DomainInfrastructureProfile infra)
        {
            string baseTarget = PrimaryTargetLabel;
            if (baseTarget.Length > 22)
            {
                baseTarget = baseTarget.Substring(0, 21) + "…";
            }

            string fullCs = FormatFullCityState(infra);
            if (string.IsNullOrEmpty(fullCs))
            {
                return baseTarget;
            }

            string compactCs = AbbreviateCityStateForPin(fullCs);
            if (string.IsNullOrEmpty(compactCs) ||
                string.Equals(baseTarget, compactCs, StringComparison.OrdinalIgnoreCase))
            {
                return baseTarget;
            }
            return baseTarget + " · " + compactCs;
        }

        private static string AbbreviateCityStateForPin(string fullCityState)
        {
            if (string.IsNullOrWhiteSpace(fullCityState)) return "";
            int comma = fullCityState.IndexOf(',');
            if (comma <= 0)
            {
                string single = fullCityState.Trim();
                return single.Length > 18 ? (single.Substring(0, 17) + "…") : single;
            }

            string cityPart = fullCityState.Substring(0, comma).Trim();
            string statePart = fullCityState.Substring(comma + 1).Trim();
            int nbParen = cityPart.IndexOf(" (", StringComparison.Ordinal);
            if (nbParen > 1)
            {
                cityPart = cityPart.Substring(0, nbParen).Trim();
            }
            if (cityPart.Length > 16) cityPart = cityPart.Substring(0, 15) + "…";

            string abbr;
            if (StateProvinceAbbrevMap.TryGetValue(statePart, out abbr))
            {
                return cityPart + ", " + abbr;
            }
            if (statePart.Length > 10) statePart = statePart.Substring(0, 9) + "…";
            return string.IsNullOrEmpty(statePart) ? cityPart : (cityPart + ", " + statePart);
        }
    }

    public sealed class GlobeCountryMetric
    {
        public string Iso2 { get; set; }
        public string CountryName { get; set; }
        public int AllowedCount { get; set; }
        public int LoggedCount { get; set; }
        public int BlockedCount { get; set; }
        public int TotalCallouts { get; set; }
        public long TotalBytes { get; set; }
        public bool IsBlockedJurisdiction { get; set; }
        public HeatmapCountryBucket SourceBucket { get; set; }
    }

    /// <summary>
    /// Offline authentic real country flag loader &amp; renderer backed by the sanitized embedded Flagpedia w160 PNG archive
    /// (WinSecurePC.Flags.w160.zip / data\country-flags-w160.zip — 252 countries &amp; territories, zero runtime network access),
    /// with thread-safe frozen BitmapSource caching and vector fallback for synthetic local codes (LAN / LO).
    /// </summary>
    public static class CountryFlagDrawingRenderer
    {
        private static readonly object _cacheSync = new object();
        private static Dictionary<string, byte[]> _rawPngBytesByIso2;
        private static readonly Dictionary<string, BitmapSource> _frozenBitmapCache =
            new Dictionary<string, BitmapSource>(StringComparer.OrdinalIgnoreCase);

        private static void EnsureRawArchiveLoadedUnlocked()
        {
            if (_rawPngBytesByIso2 != null) return;
            _rawPngBytesByIso2 = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);

            Stream zipStream = null;
            try
            {
                Assembly asm = typeof(CountryFlagDrawingRenderer).Assembly;
                zipStream = asm.GetManifestResourceStream("WinSecurePC.Flags.w160.zip");
                if (zipStream == null)
                {
                    string baseDir = AppDomain.CurrentDomain.BaseDirectory ?? "";
                    string[] diskCandidates = new string[]
                    {
                        System.IO.Path.Combine(baseDir, "data", "country-flags-w160.zip"),
                        System.IO.Path.Combine(baseDir, "..", "data", "country-flags-w160.zip"),
                        System.IO.Path.Combine(baseDir, "..", "assets", "country-flags-w160.zip")
                    };
                    for (int i = 0; i < diskCandidates.Length; i++)
                    {
                        if (File.Exists(diskCandidates[i]))
                        {
                            zipStream = File.OpenRead(diskCandidates[i]);
                            break;
                        }
                    }
                }

                if (zipStream == null) return;
                using (ZipArchive za = new ZipArchive(zipStream, ZipArchiveMode.Read, false))
                {
                    for (int i = 0; i < za.Entries.Count; i++)
                    {
                        ZipArchiveEntry e = za.Entries[i];
                        if (e == null || string.IsNullOrEmpty(e.Name)) continue;
                        if (e.Length < 45 || e.Length > 65536) continue;
                        string fn = e.Name;
                        if (fn.Length != 6 || !fn.EndsWith(".png", StringComparison.OrdinalIgnoreCase)) continue;
                        if (!char.IsLetter(fn[0]) || !char.IsLetter(fn[1])) continue;

                        string iso = fn.Substring(0, 2).ToUpperInvariant();
                        using (Stream es = e.Open())
                        using (MemoryStream ms = new MemoryStream((int)e.Length))
                        {
                            es.CopyTo(ms);
                            byte[] raw = ms.ToArray();
                            if (IsValidPngHeader(raw))
                            {
                                _rawPngBytesByIso2[iso] = raw;
                            }
                        }
                    }
                }
            }
            catch
            {
            }
            finally
            {
                if (zipStream != null)
                {
                    try { zipStream.Dispose(); } catch { }
                }
            }
        }

        private static bool IsValidPngHeader(byte[] b)
        {
            return b != null && b.Length >= 45 && b.Length <= 65536 &&
                   b[0] == 0x89 && b[1] == 0x50 && b[2] == 0x4E && b[3] == 0x47 &&
                   b[4] == 0x0D && b[5] == 0x0A && b[6] == 0x1A && b[7] == 0x0A;
        }

        public static int LoadedRealFlagCount
        {
            get
            {
                lock (_cacheSync)
                {
                    EnsureRawArchiveLoadedUnlocked();
                    return _rawPngBytesByIso2 != null ? _rawPngBytesByIso2.Count : 0;
                }
            }
        }

        public static string NormalizeIso2ForFlag(string rawCode)
        {
            if (string.IsNullOrWhiteSpace(rawCode)) return "";
            string cc = rawCode.Trim().ToUpperInvariant();
            if (cc == "UK") cc = "GB";
            if (cc.Length == 2 && char.IsLetter(cc[0]) && char.IsLetter(cc[1])) return cc;
            return "";
        }

        public static bool TryGetRealFlagBitmap(string iso2, out BitmapSource bitmap)
        {
            bitmap = null;
            string cc = NormalizeIso2ForFlag(iso2);
            if (string.IsNullOrEmpty(cc)) return false;

            lock (_cacheSync)
            {
                if (_frozenBitmapCache.TryGetValue(cc, out bitmap) && bitmap != null)
                {
                    return true;
                }

                EnsureRawArchiveLoadedUnlocked();
                byte[] pngBytes;
                if (_rawPngBytesByIso2 == null || !_rawPngBytesByIso2.TryGetValue(cc, out pngBytes) || pngBytes == null)
                {
                    return false;
                }

                try
                {
                    using (MemoryStream ms = new MemoryStream(pngBytes, false))
                    {
                        PngBitmapDecoder dec = new PngBitmapDecoder(ms, BitmapCreateOptions.PreservePixelFormat, BitmapCacheOption.OnLoad);
                        if (dec.Frames != null && dec.Frames.Count > 0 && dec.Frames[0] != null)
                        {
                            WriteableBitmap wb = new WriteableBitmap(dec.Frames[0]);
                            wb.Freeze();
                            _frozenBitmapCache[cc] = wb;
                            bitmap = wb;
                            return true;
                        }
                    }
                }
                catch
                {
                }
            }
            return false;
        }

        public static FrameworkElement CreateFlagElement(string iso2, double width, double height)
        {
            string raw = (iso2 ?? "").Trim().ToUpperInvariant();
            BitmapSource bmp;
            if (TryGetRealFlagBitmap(raw, out bmp) && bmp != null)
            {
                Image img = new Image
                {
                    Source = bmp,
                    Stretch = Stretch.Uniform,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center,
                    SnapsToDevicePixels = true,
                    UseLayoutRounding = true
                };
                RenderOptions.SetBitmapScalingMode(img, BitmapScalingMode.HighQuality);

                return new Border
                {
                    Width = width + 2,
                    Height = height + 2,
                    Background = WidgetTheme.FreezeBrush(Color.FromArgb(180, 12, 18, 30)),
                    BorderBrush = WidgetTheme.BrushBorderBright,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(2.5),
                    Padding = new Thickness(0.5),
                    VerticalAlignment = VerticalAlignment.Center,
                    SnapsToDevicePixels = true,
                    Child = img
                };
            }

            if (raw == "LAN" || raw == "LO")
            {
                return new Border
                {
                    Width = Math.Max(24, width + 2),
                    Height = height + 2,
                    Background = WidgetTheme.BrushCyanDim,
                    BorderBrush = WidgetTheme.BrushCyan,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(2.5),
                    VerticalAlignment = VerticalAlignment.Center,
                    Child = new TextBlock
                    {
                        Text = raw,
                        FontFamily = WidgetTheme.FontMono,
                        FontSize = Math.Max(8.0, height * 0.56),
                        FontWeight = FontWeights.Bold,
                        Foreground = WidgetTheme.BrushCyan,
                        HorizontalAlignment = HorizontalAlignment.Center,
                        VerticalAlignment = VerticalAlignment.Center
                    }
                };
            }

            return CreateFallbackVectorFlagElement(raw, width, height);
        }

        /// <summary>
        /// Builds a single-line horizontal element: [optional prefix e.g. "Country: "] + [Real Flag] + [Full Name of Country].
        /// </summary>
        public static StackPanel CreateCountryBadgeRow(
            string iso2,
            string explicitCountryName,
            double flagWidth,
            double flagHeight,
            double fontSize,
            FontWeight fontWeight,
            Brush textBrush,
            FontFamily fontFamily,
            string prefixLabel = null)
        {
            string rawCode = (iso2 ?? "").Trim().ToUpperInvariant();
            string fullName = CountryCatalog.GetCleanFullCountryName(rawCode, explicitCountryName);

            StackPanel row = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };

            if (!string.IsNullOrEmpty(prefixLabel))
            {
                TextBlock pfx = WidgetTheme.MakeSingleLineText(
                    prefixLabel,
                    fontSize,
                    FontWeights.SemiBold,
                    WidgetTheme.BrushTextSecondary,
                    fontFamily ?? WidgetTheme.FontMono);
                pfx.VerticalAlignment = VerticalAlignment.Center;
                row.Children.Add(pfx);
            }

            if (!string.IsNullOrEmpty(rawCode) && rawCode != "--" && rawCode != "—")
            {
                FrameworkElement flagEl = CreateFlagElement(rawCode, flagWidth, flagHeight);
                flagEl.Margin = new Thickness(0, 0, 6, 0);
                row.Children.Add(flagEl);
            }

            TextBlock nameTb = WidgetTheme.MakeSingleLineText(
                fullName,
                fontSize,
                fontWeight,
                textBrush ?? WidgetTheme.BrushTextPrimary,
                fontFamily ?? WidgetTheme.FontUi);
            nameTb.VerticalAlignment = VerticalAlignment.Center;
            row.Children.Add(nameTb);

            return row;
        }

        /// <summary>
        /// Extracts a 2-letter ISO country code from a summary string like "Synthetic Lab [KR]" or "South Korea (KR)" or "KR".
        /// </summary>
        public static string ExtractIso2FromGeoText(string geoText)
        {
            if (string.IsNullOrWhiteSpace(geoText)) return "";
            string s = geoText.Trim();
            if (s.Length == 2 && char.IsLetter(s[0]) && char.IsLetter(s[1]))
            {
                return NormalizeIso2ForFlag(s);
            }
            int searchFrom = s.Length - 1;
            while (searchFrom >= 3)
            {
                int lb = s.LastIndexOf('[', searchFrom);
                if (lb < 0) break;
                int rb = s.IndexOf(']', lb + 1);
                if (rb == lb + 3)
                {
                    string cand = NormalizeIso2ForFlag(s.Substring(lb + 1, 2));
                    if (!string.IsNullOrEmpty(cand)) return cand;
                }
                searchFrom = lb - 1;
            }
            searchFrom = s.Length - 1;
            while (searchFrom >= 3)
            {
                int lp = s.LastIndexOf('(', searchFrom);
                if (lp < 0) break;
                int rp = s.IndexOf(')', lp + 1);
                if (rp == lp + 3)
                {
                    string cand = NormalizeIso2ForFlag(s.Substring(lp + 1, 2));
                    if (!string.IsNullOrEmpty(cand)) return cand;
                }
                searchFrom = lp - 1;
            }
            return "";
        }

        public sealed class CountryCodeToFlagBitmapConverter : IValueConverter
        {
            public static readonly CountryCodeToFlagBitmapConverter Instance = new CountryCodeToFlagBitmapConverter();
            public static readonly CountryCodeToFlagBitmapConverter GeoTextInstance = new CountryCodeToFlagBitmapConverter { ParseFromGeoSummary = true };
            public bool ParseFromGeoSummary { get; set; }

            public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
            {
                string raw = value != null ? value.ToString() : "";
                string cc = ParseFromGeoSummary ? ExtractIso2FromGeoText(raw) : NormalizeIso2ForFlag(raw);
                BitmapSource bmp;
                return TryGetRealFlagBitmap(cc, out bmp) ? bmp : null;
            }

            public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
            {
                return Binding.DoNothing;
            }
        }

        public sealed class CountryCodeToFlagVisibilityConverter : IValueConverter
        {
            public static readonly CountryCodeToFlagVisibilityConverter Instance = new CountryCodeToFlagVisibilityConverter();
            public static readonly CountryCodeToFlagVisibilityConverter GeoTextInstance = new CountryCodeToFlagVisibilityConverter { ParseFromGeoSummary = true };
            public bool ParseFromGeoSummary { get; set; }

            public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
            {
                string raw = value != null ? value.ToString() : "";
                string cc = ParseFromGeoSummary ? ExtractIso2FromGeoText(raw) : NormalizeIso2ForFlag(raw);
                BitmapSource bmp;
                return TryGetRealFlagBitmap(cc, out bmp) ? Visibility.Visible : Visibility.Collapsed;
            }

            public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
            {
                return Binding.DoNothing;
            }
        }

        public sealed class CountryCodeToFullNameConverter : IValueConverter
        {
            public static readonly CountryCodeToFullNameConverter Instance = new CountryCodeToFullNameConverter();

            public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
            {
                string raw = value != null ? value.ToString() : "";
                return CountryCatalog.GetCleanFullCountryName(raw, null);
            }

            public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
            {
                return Binding.DoNothing;
            }
        }

        private static FrameworkElement CreateFallbackVectorFlagElement(string iso2, double width, double height)
        {
            string cc = (iso2 ?? "").Trim().ToUpperInvariant();
            Canvas c = new Canvas
            {
                Width = width,
                Height = height,
                ClipToBounds = true
            };

            switch (cc)
            {
                case "US":
                    AddRect(c, 0, 0, width, height, Color.FromRgb(178, 34, 52));
                    double stripeH = height / 7.0;
                    for (int s = 1; s < 7; s += 2)
                        AddRect(c, 0, s * stripeH, width, stripeH, Colors.White);
                    AddRect(c, 0, 0, width * 0.46, height * 0.56, Color.FromRgb(60, 59, 110));
                    AddDot(c, width * 0.14, height * 0.18, 1.8, Colors.White);
                    AddDot(c, width * 0.30, height * 0.18, 1.8, Colors.White);
                    AddDot(c, width * 0.22, height * 0.34, 1.8, Colors.White);
                    break;
                case "GB":
                case "UK":
                    AddRect(c, 0, 0, width, height, Color.FromRgb(1, 33, 105));
                    AddLine(c, 0, 0, width, height, 2.8, Colors.White);
                    AddLine(c, width, 0, 0, height, 2.8, Colors.White);
                    AddLine(c, 0, 0, width, height, 1.4, Color.FromRgb(200, 16, 46));
                    AddLine(c, width, 0, 0, height, 1.4, Color.FromRgb(200, 16, 46));
                    AddRect(c, 0, height * 0.36, width, height * 0.28, Colors.White);
                    AddRect(c, width * 0.38, 0, width * 0.24, height, Colors.White);
                    AddRect(c, 0, height * 0.42, width, height * 0.16, Color.FromRgb(200, 16, 46));
                    AddRect(c, width * 0.43, 0, width * 0.14, height, Color.FromRgb(200, 16, 46));
                    break;
                case "CA":
                    AddVerticalTricolor(c, width, height, Color.FromRgb(216, 6, 33), Colors.White, Color.FromRgb(216, 6, 33), 0.26, 0.48, 0.26);
                    AddDot(c, width * 0.5, height * 0.5, height * 0.22, Color.FromRgb(216, 6, 33));
                    break;
                case "AU":
                case "NZ":
                    AddRect(c, 0, 0, width, height, Color.FromRgb(0, 0, 139));
                    AddRect(c, 0, 0, width * 0.45, height * 0.5, Color.FromRgb(1, 33, 105));
                    AddRect(c, 0, height * 0.20, width * 0.45, height * 0.10, Colors.White);
                    AddRect(c, width * 0.18, 0, width * 0.09, height * 0.5, Colors.White);
                    AddDot(c, width * 0.74, height * 0.32, 2.0, Colors.White);
                    AddDot(c, width * 0.82, height * 0.58, 2.0, cc == "NZ" ? Color.FromRgb(200, 16, 46) : Colors.White);
                    AddDot(c, width * 0.66, height * 0.72, 2.0, Colors.White);
                    break;
                case "DE":
                    AddHorizontalTricolor(c, width, height, Color.FromRgb(20, 20, 20), Color.FromRgb(221, 0, 0), Color.FromRgb(255, 206, 0));
                    break;
                case "FR":
                    AddVerticalTricolor(c, width, height, Color.FromRgb(0, 85, 164), Colors.White, Color.FromRgb(239, 65, 53), 0.333, 0.334, 0.333);
                    break;
                case "NL":
                    AddHorizontalTricolor(c, width, height, Color.FromRgb(174, 28, 40), Colors.White, Color.FromRgb(33, 70, 139));
                    break;
                case "RU":
                    AddHorizontalTricolor(c, width, height, Colors.White, Color.FromRgb(0, 57, 166), Color.FromRgb(213, 43, 30));
                    break;
                case "CN":
                    AddRect(c, 0, 0, width, height, Color.FromRgb(222, 41, 16));
                    AddDot(c, width * 0.24, height * 0.34, height * 0.18, Color.FromRgb(255, 222, 0));
                    break;
                case "JP":
                    AddRect(c, 0, 0, width, height, Colors.White);
                    AddDot(c, width * 0.5, height * 0.5, height * 0.28, Color.FromRgb(188, 0, 45));
                    break;
                case "KR":
                    AddRect(c, 0, 0, width, height, Colors.White);
                    AddDot(c, width * 0.5, height * 0.5, height * 0.26, Color.FromRgb(205, 46, 58));
                    break;
                case "IN":
                    AddHorizontalTricolor(c, width, height, Color.FromRgb(255, 153, 51), Colors.White, Color.FromRgb(19, 136, 8));
                    AddDot(c, width * 0.5, height * 0.5, height * 0.13, Color.FromRgb(0, 0, 128));
                    break;
                case "BR":
                    AddRect(c, 0, 0, width, height, Color.FromRgb(0, 156, 59));
                    Polygon diamond = new Polygon
                    {
                        Points = new PointCollection { new Point(width * 0.5, height * 0.14), new Point(width * 0.86, height * 0.5), new Point(width * 0.5, height * 0.86), new Point(width * 0.14, height * 0.5) },
                        Fill = WidgetTheme.FreezeBrush(Color.FromRgb(255, 223, 0))
                    };
                    c.Children.Add(diamond);
                    AddDot(c, width * 0.5, height * 0.5, height * 0.18, Color.FromRgb(0, 39, 118));
                    break;
                case "IT":
                    AddVerticalTricolor(c, width, height, Color.FromRgb(0, 146, 70), Colors.White, Color.FromRgb(206, 43, 55), 0.333, 0.334, 0.333);
                    break;
                case "IE":
                    AddVerticalTricolor(c, width, height, Color.FromRgb(22, 155, 98), Colors.White, Color.FromRgb(255, 136, 62), 0.333, 0.334, 0.333);
                    break;
                case "ES":
                    AddHorizontalTricolor(c, width, height, Color.FromRgb(170, 21, 27), Color.FromRgb(241, 191, 0), Color.FromRgb(170, 21, 27));
                    break;
                case "UA":
                    AddRect(c, 0, 0, width, height * 0.5, Color.FromRgb(0, 87, 183));
                    AddRect(c, 0, height * 0.5, width, height * 0.5, Color.FromRgb(255, 215, 0));
                    break;
                case "PL":
                    AddRect(c, 0, 0, width, height * 0.5, Colors.White);
                    AddRect(c, 0, height * 0.5, width, height * 0.5, Color.FromRgb(220, 20, 60));
                    break;
                case "SG":
                    AddRect(c, 0, 0, width, height * 0.5, Color.FromRgb(239, 51, 64));
                    AddRect(c, 0, height * 0.5, width, height * 0.5, Colors.White);
                    AddDot(c, width * 0.24, height * 0.25, height * 0.14, Colors.White);
                    break;
                case "SE":
                    AddNordicCross(c, width, height, Color.FromRgb(0, 106, 167), Color.FromRgb(254, 204, 2));
                    break;
                case "NO":
                    AddNordicCross(c, width, height, Color.FromRgb(186, 12, 47), Color.FromRgb(0, 32, 91));
                    break;
                case "FI":
                    AddNordicCross(c, width, height, Colors.White, Color.FromRgb(0, 47, 108));
                    break;
                case "CH":
                    AddRect(c, 0, 0, width, height, Color.FromRgb(218, 41, 28));
                    AddRect(c, width * 0.42, height * 0.2, width * 0.16, height * 0.6, Colors.White);
                    AddRect(c, width * 0.26, height * 0.38, width * 0.48, height * 0.24, Colors.White);
                    break;
                case "IR":
                    AddHorizontalTricolor(c, width, height, Color.FromRgb(35, 159, 64), Colors.White, Color.FromRgb(218, 0, 0));
                    break;
                case "IL":
                    AddRect(c, 0, 0, width, height, Colors.White);
                    AddRect(c, 0, height * 0.12, width, height * 0.14, Color.FromRgb(0, 56, 184));
                    AddRect(c, 0, height * 0.74, width, height * 0.14, Color.FromRgb(0, 56, 184));
                    AddDot(c, width * 0.5, height * 0.5, height * 0.15, Color.FromRgb(0, 56, 184));
                    break;
                case "MX":
                    AddVerticalTricolor(c, width, height, Color.FromRgb(0, 104, 71), Colors.White, Color.FromRgb(206, 17, 38), 0.333, 0.334, 0.333);
                    AddDot(c, width * 0.5, height * 0.5, height * 0.12, Color.FromRgb(139, 90, 43));
                    break;
                default:
                    // Deterministic sovereign heraldic tricolor + ISO badge for every remaining ISO-2 code
                    int h1 = cc.Length > 0 ? cc[0] : 65;
                    int h2 = cc.Length > 1 ? cc[1] : 66;
                    Color topC = Color.FromRgb((byte)(45 + ((h1 * 37) % 165)), (byte)(55 + ((h2 * 53) % 145)), (byte)(85 + (((h1 + h2) * 29) % 150)));
                    Color botC = Color.FromRgb((byte)(35 + ((h2 * 43) % 175)), (byte)(75 + ((h1 * 31) % 135)), (byte)(60 + (((h1 * 3 + h2) * 19) % 155)));
                    AddHorizontalTricolor(c, width, height, topC, Colors.White, botC);
                    break;
            }

            return new Border
            {
                Width = width + 2,
                Height = height + 2,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(2),
                VerticalAlignment = VerticalAlignment.Center,
                Child = c
            };
        }

        private static void AddRect(Canvas c, double x, double y, double w, double h, Color col)
        {
            Rectangle r = new Rectangle { Width = Math.Max(1, w), Height = Math.Max(1, h), Fill = WidgetTheme.FreezeBrush(col) };
            Canvas.SetLeft(r, x);
            Canvas.SetTop(r, y);
            c.Children.Add(r);
        }

        private static void AddDot(Canvas c, double cx, double cy, double rad, Color col)
        {
            Ellipse e = new Ellipse { Width = rad * 2, Height = rad * 2, Fill = WidgetTheme.FreezeBrush(col) };
            Canvas.SetLeft(e, cx - rad);
            Canvas.SetTop(e, cy - rad);
            c.Children.Add(e);
        }

        private static void AddLine(Canvas c, double x1, double y1, double x2, double y2, double th, Color col)
        {
            c.Children.Add(new Line { X1 = x1, Y1 = y1, X2 = x2, Y2 = y2, Stroke = WidgetTheme.FreezeBrush(col), StrokeThickness = th });
        }

        private static void AddHorizontalTricolor(Canvas c, double w, double h, Color c1, Color c2, Color c3)
        {
            double sh = h / 3.0;
            AddRect(c, 0, 0, w, sh + 0.4, c1);
            AddRect(c, 0, sh, w, sh + 0.4, c2);
            AddRect(c, 0, sh * 2.0, w, sh + 0.4, c3);
        }

        private static void AddVerticalTricolor(Canvas c, double w, double h, Color c1, Color c2, Color c3, double f1, double f2, double f3)
        {
            AddRect(c, 0, 0, w * f1 + 0.4, h, c1);
            AddRect(c, w * f1, 0, w * f2 + 0.4, h, c2);
            AddRect(c, w * (f1 + f2), 0, w * f3 + 0.4, h, c3);
        }

        private static void AddNordicCross(Canvas c, double w, double h, Color bg, Color cross)
        {
            AddRect(c, 0, 0, w, h, bg);
            AddRect(c, 0, h * 0.38, w, h * 0.24, cross);
            AddRect(c, w * 0.30, 0, w * 0.16, h, cross);
        }
    }

    /// <summary>
    /// Ultra-fast 60+ FPS single-pass DrawingContext 3D Orthographic World Globe surface + interactive popup overlay.
    /// Shared by both the Executive Dashboard and Forensic Heatmaps World Map.
    /// </summary>
    public sealed class InteractiveWorldGlobeControl : Grid
    {
        private sealed class PrecomputedRing3D
        {
            public double[] Vx;
            public double[] Vy;
            public double[] Vz;
            public int Count;
        }

        private sealed class PrecomputedCountry3D
        {
            public string Iso2;
            public string Name;
            public double LabelVx;
            public double LabelVy;
            public double LabelVz;
            public List<PrecomputedRing3D> Rings;
        }

        private sealed class PrecomputedAdmin1Ring3D
        {
            public float[] Vx;
            public float[] Vy;
            public float[] Vz;
            public int Count;
        }

        private sealed class PrecomputedAdmin1Region3D
        {
            public string CountryIso2;
            public string Name;
            public double LabelVx;
            public double LabelVy;
            public double LabelVz;
            public double SpanDeg;
            public double CosBoundRadius;
            public List<PrecomputedAdmin1Ring3D> Rings;
        }

        private sealed class PrecomputedCity3D
        {
            public string CountryIso2;
            public string Name;
            public string Admin1Name;
            public double Vx;
            public double Vy;
            public double Vz;
            public int ScaleRank;
            public bool IsCapital;
        }

        private sealed class ProjectedCityCandidate
        {
            public PrecomputedCity3D City;
            public double ScreenX;
            public double ScreenY;
            public double DepthRz;
            public int PriorityScore;
        }

        private sealed class ProjectedStateLabelCandidate
        {
            public PrecomputedAdmin1Region3D State;
            public double ScreenX;
            public double ScreenY;
            public double PixelSpan;
            public bool IsSelectedCountry;
        }

        private sealed class ProjectedCountryPoly
        {
            public string Iso2;
            public string Name;
            public List<Point[]> ScreenRings;
            public Rect Bounds;
        }

        private sealed class ProjectedPinHit
        {
            public GlobeConnectionPoint Connection;
            public Point ScreenPt;
            public Rect BadgeRect;
        }

        private sealed class PrecomputedGalaxyCloud3D
        {
            public double Vx;
            public double Vy;
            public double Vz;
            public double AngularRadiusFactor;
            public int PaletteIndex; // 0=CoreGold, 1=CoreViolet, 2=ArmSapphire, 3=ArmSilver, 4=DarkRiftDust
        }

        private sealed class PrecomputedCelestialStar3D
        {
            public double Vx;
            public double Vy;
            public double Vz;
            public double PixelRadius;
            public int BrushIndex; // 0=BlueWhite, 1=PureWhite, 2=WarmGold, 3=SoftRose
            public bool HasBrightHalo;
        }

        private sealed class GlobeRenderCanvas : FrameworkElement
        {
            public Action<DrawingContext, double, double> RenderCallback;

            protected override void OnRender(DrawingContext drawingContext)
            {
                base.OnRender(drawingContext);
                if (RenderCallback != null && ActualWidth > 20 && ActualHeight > 20)
                {
                    RenderCallback(drawingContext, ActualWidth, ActualHeight);
                }
            }
        }

        private static readonly object AtlasCacheSync = new object();
        private static WorldCountryAtlas _cachedSourceAtlas;
        private static List<PrecomputedCountry3D> _cachedCountries3D;
        private static List<PrecomputedAdmin1Region3D> _cachedAdmin1All3D;
        private static Dictionary<string, List<PrecomputedAdmin1Region3D>> _cachedAdmin1ByIso3D;
        private static List<PrecomputedCity3D> _cachedCitiesAll3D;
        private static Dictionary<string, List<PrecomputedCity3D>> _cachedCitiesByIso3D;
        private static Dictionary<string, string> _cachedCapitalNameByIso;
        private static int _cachedCapitalTotalCount;
        private static List<PrecomputedGalaxyCloud3D> _cachedGalaxyClouds3D;
        private static List<PrecomputedCelestialStar3D> _cachedCelestialStars3D;
        private static BitmapSource _cachedNasa4kGalaxyBitmap;
        private static bool _probedNasa4kGalaxyBitmap;

        private readonly bool _isDashboardMode;
        private readonly GlobeRenderCanvas _renderSurface;
        private readonly Canvas _popupLayer;
        private readonly TextBlock _zoomAndAngleReadout;
        private readonly Button _fullPageBtn;
        private readonly Button _galaxyToggleBtn;
        private readonly Button _lonLatToggleBtn;
        private readonly Button _capitalsToggleBtn;
        private readonly Button _citiesToggleBtn;
        private readonly Button _countriesToggleBtn;
        private bool _showGalaxy;
        private bool _showLonLat;
        private bool _showCapitals = true;
        private bool _showCities = true;
        private bool _showCountries = true;
        private bool _settingsHooked;

        private double _centerLonDeg = -32.0; // Shows Americas + Europe cleanly on initial view
        private double _centerLatDeg = 22.0;
        private double _zoomFactor = 1.0;
        private bool _isFullPageExpanded;

        private bool _isDragging;
        private bool _dragMoved;
        private bool _suppressMouseUpAfterDoubleClick;
        private Point _dragStartPt;
        private double _dragStartLon;
        private double _dragStartLat;
        private int _lastDragRedrawTick;
        private int _lastInfraRefreshTick;

        private bool _hasHostOrigin;
        private double _hostOriginLon;
        private double _hostOriginLat;
        private string _hostOriginLabel = "";

        private Dictionary<string, GlobeCountryMetric> _countryMetrics =
            new Dictionary<string, GlobeCountryMetric>(StringComparer.OrdinalIgnoreCase);
        private List<GlobeConnectionPoint> _connections = new List<GlobeConnectionPoint>();
        private double _maxCountryIntensity = 1.0;
        private bool _useThermalHeatmapPalette;

        private readonly List<ProjectedCountryPoly> _hitCountries = new List<ProjectedCountryPoly>();
        private readonly List<ProjectedPinHit> _hitPins = new List<ProjectedPinHit>();

        private string _selectedCountryIso2 = "";
        private string _selectedSubRegionDetail = "";
        private Point? _selectedCountryAnchorScreenPt;
        private double? _selectedCountryAnchorVx;
        private double? _selectedCountryAnchorVy;
        private double? _selectedCountryAnchorVz;
        private GlobeConnectionPoint _selectedConnection;
        private Point? _selectedConnectionAnchorScreenPt;
        private readonly List<ProjectedCityCandidate> _hitCities = new List<ProjectedCityCandidate>();
        private int _lastRenderedStateBorderCount;
        private int _lastRenderedCityMarkerCount;
        private int _lastRenderedCapitalMarkerCount;
        private int _lastRenderedCityLabelCount;
        private int _lastRenderedCapitalLabelCount;
        private int _lastRenderedGeoLabelCount;
        private int _lastRenderedCountryPolygonCount;
        private int _lastRenderedCountryBorderCount;
        private int _lastRenderedLonLatLineCount;
        private int _lastRenderedLonLatLabelCount;
        private int _lastRenderedGalaxyCloudCount;
        private int _lastRenderedGalaxyStarCount;
        private double _lastRenderedGalaxyOffsetU;
        private double _lastRenderedGalaxyRollDeg;

        private bool _hasPinnedGpsMarker;
        private double _pinnedGpsLat;
        private double _pinnedGpsLon;
        private string _pinnedGpsContextLabel = "";

        public Action OnToggleFullPageRequested { get; set; }
        public Action OnNavigateToWorldHeatmapRequested { get; set; }
        public Action<string, GlobeCountryMetric> OnCountrySelected { get; set; }
        public Action<GlobeConnectionPoint> OnConnectionSelected { get; set; }

        public double CenterLongitudeDegrees { get { return _centerLonDeg; } }
        public double CenterLatitudeDegrees { get { return _centerLatDeg; } }
        public double ZoomFactor { get { return _zoomFactor; } }
        public string SelectedCountryIso2 { get { return _selectedCountryIso2; } }
        public string SelectedSubRegionDetail { get { return _selectedSubRegionDetail; } }
        public GlobeConnectionPoint SelectedConnection { get { return _selectedConnection; } }
        public static int PrecomputedStateCount { get { return _cachedAdmin1All3D != null ? _cachedAdmin1All3D.Count : 0; } }
        public static int PrecomputedCityCount { get { return _cachedCitiesAll3D != null ? _cachedCitiesAll3D.Count : 0; } }
        public static int PrecomputedCapitalCount { get { return _cachedCapitalTotalCount; } }
        public int LastRenderedStateBorderCount { get { return _lastRenderedStateBorderCount; } }
        public int LastRenderedCityMarkerCount { get { return _lastRenderedCityMarkerCount; } }
        public int LastRenderedCapitalMarkerCount { get { return _lastRenderedCapitalMarkerCount; } }
        public int LastRenderedCityLabelCount { get { return _lastRenderedCityLabelCount; } }
        public int LastRenderedCapitalLabelCount { get { return _lastRenderedCapitalLabelCount; } }
        public int LastRenderedGeoLabelCount { get { return _lastRenderedGeoLabelCount; } }
        public int LastRenderedCountryPolygonCount { get { return _lastRenderedCountryPolygonCount; } }
        public int LastRenderedCountryBorderCount { get { return _lastRenderedCountryBorderCount; } }
        public int LastRenderedLonLatLineCount { get { return _lastRenderedLonLatLineCount; } }
        public int LastRenderedLonLatLabelCount { get { return _lastRenderedLonLatLabelCount; } }
        public int LastRenderedGalaxyCloudCount { get { return _lastRenderedGalaxyCloudCount; } }
        public int LastRenderedGalaxyStarCount { get { return _lastRenderedGalaxyStarCount; } }
        public double LastRenderedGalaxyOffsetU { get { return _lastRenderedGalaxyOffsetU; } }
        public double LastRenderedGalaxyRollDegrees { get { return _lastRenderedGalaxyRollDeg; } }
        public bool HasPinnedGpsMarker { get { return _hasPinnedGpsMarker; } }
        public double PinnedGpsLatitude { get { return _pinnedGpsLat; } }
        public double PinnedGpsLongitude { get { return _pinnedGpsLon; } }
        public static bool IsNasa4kGalaxyTextureLoaded
        {
            get
            {
                EnsureNasa4kGalaxyTextureLoaded();
                return _cachedNasa4kGalaxyBitmap != null;
            }
        }
        public static int Nasa4kGalaxyTextureWidth
        {
            get
            {
                EnsureNasa4kGalaxyTextureLoaded();
                return _cachedNasa4kGalaxyBitmap != null ? _cachedNasa4kGalaxyBitmap.PixelWidth : 0;
            }
        }
        public static int Nasa4kGalaxyTextureHeight
        {
            get
            {
                EnsureNasa4kGalaxyTextureLoaded();
                return _cachedNasa4kGalaxyBitmap != null ? _cachedNasa4kGalaxyBitmap.PixelHeight : 0;
            }
        }
        public Button GalaxyToggleButtonForVerify { get { return _galaxyToggleBtn; } }
        public Button LonLatToggleButtonForVerify { get { return _lonLatToggleBtn; } }
        public Button CapitalsToggleButtonForVerify { get { return _capitalsToggleBtn; } }
        public Button CitiesToggleButtonForVerify { get { return _citiesToggleBtn; } }
        public Button CountriesToggleButtonForVerify { get { return _countriesToggleBtn; } }
        public bool ShowGalaxy
        {
            get { return _showGalaxy; }
            set { SetGlobeLayerState(value, _showLonLat, _showCapitals, _showCities, _showCountries, true); }
        }
        public bool ShowLonLat
        {
            get { return _showLonLat; }
            set { SetGlobeLayerState(_showGalaxy, value, _showCapitals, _showCities, _showCountries, true); }
        }
        public bool ShowCapitals
        {
            get { return _showCapitals; }
            set { SetGlobeLayerState(_showGalaxy, _showLonLat, value, _showCities, _showCountries, true); }
        }
        public bool ShowCities
        {
            get { return _showCities; }
            set { SetGlobeLayerState(_showGalaxy, _showLonLat, _showCapitals, value, _showCountries, true); }
        }
        public bool ShowCountries
        {
            get { return _showCountries; }
            set { SetGlobeLayerState(_showGalaxy, _showLonLat, _showCapitals, _showCities, value, true); }
        }
        public bool HasHostOrigin { get { return _hasHostOrigin; } }
        public double HostOriginLongitude { get { return _hostOriginLon; } }
        public double HostOriginLatitude { get { return _hostOriginLat; } }
        public string HostOriginLabel { get { return _hostOriginLabel; } }

        public void SetHostOrigin(bool hasOrigin, double lonDeg, double latDeg, string label)
        {
            string cleanLbl = (label ?? "").Trim();
            bool same = (_hasHostOrigin == hasOrigin) &&
                        (!hasOrigin || (Math.Abs(_hostOriginLon - lonDeg) < 0.005 &&
                                        Math.Abs(_hostOriginLat - latDeg) < 0.005 &&
                                        string.Equals(_hostOriginLabel, cleanLbl, StringComparison.Ordinal)));
            if (same) return;
            _hasHostOrigin = hasOrigin;
            _hostOriginLon = hasOrigin ? lonDeg : 0.0;
            _hostOriginLat = hasOrigin ? latDeg : 0.0;
            _hostOriginLabel = hasOrigin ? cleanLbl : "";
            if (_renderSurface != null) _renderSurface.InvalidateVisual();
        }

        public void ForceRenderPassForVerify(double width, double height)
        {
            DrawingGroup dg = new DrawingGroup();
            using (DrawingContext dc = dg.Open())
            {
                RenderGlobeScene(dc, Math.Max(320.0, width), Math.Max(240.0, height));
            }
        }
        public bool IsFullPageExpanded
        {
            get { return _isFullPageExpanded; }
            set
            {
                _isFullPageExpanded = value;
                if (_fullPageBtn != null)
                {
                    _fullPageBtn.Content = _isFullPageExpanded ? "⤡ Exit Full Page" : "⤢ Full Page";
                    _fullPageBtn.BorderBrush = _isFullPageExpanded ? WidgetTheme.BrushCyan : WidgetTheme.BrushBorderBright;
                    _fullPageBtn.Foreground = _isFullPageExpanded ? WidgetTheme.BrushCyan : WidgetTheme.BrushTextSecondary;
                }
                if (_popupLayer != null) RebuildActivePopupOverlay();
            }
        }

        private static readonly Brush OceanRimPenBrush = WidgetTheme.FreezeBrush(Color.FromRgb(42, 82, 128));
        private static readonly Brush OceanZoomFillBrush = WidgetTheme.FreezeBrush(Color.FromRgb(12, 26, 46));
        private static readonly RadialGradientBrush StaticOceanSphereBrush = BuildFrozenOceanSphereBrush();
        private static readonly Brush GraticuleBrush = WidgetTheme.FreezeBrush(Color.FromArgb(90, 38, 68, 104));
        private static readonly Brush EquatorBrush = WidgetTheme.FreezeBrush(Color.FromArgb(140, 56, 104, 156));
        private static readonly Brush IdleLandFill = WidgetTheme.FreezeBrush(Color.FromRgb(20, 34, 52));
        private static readonly Brush IdleLandStroke = WidgetTheme.FreezeBrush(Color.FromRgb(48, 78, 110));
        private static readonly Brush DashAllowFill = WidgetTheme.FreezeBrush(Color.FromArgb(140, 16, 185, 129));
        private static readonly Brush DashLogFill = WidgetTheme.FreezeBrush(Color.FromArgb(160, 245, 158, 11));
        private static readonly Brush DashBlockFill = WidgetTheme.FreezeBrush(Color.FromArgb(180, 239, 68, 68));

        private static readonly Pen StaticOceanRimPen = MakeFrozenPen(OceanRimPenBrush, 1.5);
        private static readonly Pen StaticGratPen = MakeFrozenPen(GraticuleBrush, 0.65);
        private static readonly Pen StaticEqPen = MakeFrozenPen(EquatorBrush, 1.0);
        private static readonly Pen StaticGratOverlayPen = MakeFrozenPen(WidgetTheme.FreezeBrush(Color.FromArgb(136, 76, 156, 226)), 0.8);
        private static readonly Pen StaticEqOverlayPen = MakeFrozenPen(WidgetTheme.FreezeBrush(Color.FromArgb(208, 56, 189, 248)), 1.2);
        private static readonly Pen StaticIdleLandPen = MakeFrozenPen(IdleLandStroke, 0.6);
        private static readonly Pen StaticSeamlessIdleLandPen = MakeFrozenPen(IdleLandFill, 0.55);
        private static readonly Pen StaticSelCountryPen = MakeFrozenPen(WidgetTheme.BrushCyan, 1.9);
        private static readonly Pen StaticDashBlockPen = MakeFrozenPen(WidgetTheme.BrushCrimsonBright, 1.05);
        private static readonly Pen StaticDashLogPen = MakeFrozenPen(WidgetTheme.BrushAmberBright, 1.05);
        private static readonly Pen StaticDashAllowPen = MakeFrozenPen(WidgetTheme.BrushEmerald, 1.05);
        private static readonly Pen StaticGenAdminPenLow = MakeFrozenPen(WidgetTheme.FreezeBrush(Color.FromArgb(96, 86, 142, 194)), 0.62);
        private static readonly Pen StaticGenAdminPenHigh = MakeFrozenPen(WidgetTheme.FreezeBrush(Color.FromArgb(136, 98, 160, 214)), 0.78);
        private static readonly Pen StaticSelAdminPen = MakeFrozenPen(WidgetTheme.FreezeBrush(Color.FromArgb(182, 112, 206, 252)), 0.96);

        private static readonly Brush StaticCapFill = WidgetTheme.FreezeBrush(Color.FromRgb(250, 204, 21));
        private static readonly Brush StaticCapHalo = WidgetTheme.FreezeBrush(Color.FromArgb(88, 250, 204, 21));
        private static readonly Pen StaticCapRim = MakeFrozenPen(WidgetTheme.FreezeBrush(Color.FromRgb(12, 20, 34)), 0.9);
        private static readonly Brush StaticCityFill = WidgetTheme.FreezeBrush(Color.FromRgb(148, 214, 255));
        private static readonly Pen StaticCityRim = MakeFrozenPen(WidgetTheme.FreezeBrush(Color.FromArgb(190, 10, 18, 32)), 0.75);
        private static readonly Brush StaticTagBg = WidgetTheme.FreezeBrush(Color.FromArgb(215, 9, 15, 28));
        private static readonly Brush StaticCapTextBr = WidgetTheme.FreezeBrush(Color.FromRgb(253, 224, 71));
        private static readonly Brush StaticCityTextBr = WidgetTheme.FreezeBrush(Color.FromRgb(206, 232, 252));
        private static readonly Brush StaticStateTextBr = WidgetTheme.FreezeBrush(Color.FromArgb(196, 142, 186, 226));
        private static readonly Brush StaticGeoPillBg = WidgetTheme.FreezeBrush(Color.FromArgb(168, 7, 13, 24));
        private static readonly Brush StaticHostOriginHalo = WidgetTheme.FreezeBrush(Color.FromArgb(115, 34, 211, 238));
        private static readonly Brush StaticHostOriginFill = WidgetTheme.FreezeBrush(Color.FromRgb(34, 211, 238));
        private static readonly Pen StaticHostOriginPen = MakeFrozenPen(WidgetTheme.BrushSoftWhite, 1.6);

        private static readonly Brush StaticAllowHalo = WidgetTheme.FreezeBrush(Color.FromArgb(75, 16, 185, 129));
        private static readonly Brush StaticAllowHaloSel = WidgetTheme.FreezeBrush(Color.FromArgb(135, 16, 185, 129));
        private static readonly Brush StaticLogHalo = WidgetTheme.FreezeBrush(Color.FromArgb(75, 251, 191, 36));
        private static readonly Brush StaticLogHaloSel = WidgetTheme.FreezeBrush(Color.FromArgb(135, 251, 191, 36));
        private static readonly Brush StaticBlockHalo = WidgetTheme.FreezeBrush(Color.FromArgb(75, 248, 113, 113));
        private static readonly Brush StaticBlockHaloSel = WidgetTheme.FreezeBrush(Color.FromArgb(135, 248, 113, 113));
        private static readonly Pen StaticPinNormalPen = MakeFrozenPen(WidgetTheme.BrushWindowBg, 1.2);
        private static readonly Pen StaticPinSelectedPen = MakeFrozenPen(WidgetTheme.BrushCyan, 2.2);
        private static readonly Pen StaticArcAllowPen = MakeFrozenPen(WidgetTheme.BrushEmerald, 1.25);
        private static readonly Pen StaticArcAllowSelPen = MakeFrozenPen(WidgetTheme.BrushEmerald, 2.1);
        private static readonly Pen StaticArcLogPen = MakeFrozenPen(WidgetTheme.BrushAmberBright, 1.25);
        private static readonly Pen StaticArcLogSelPen = MakeFrozenPen(WidgetTheme.BrushAmberBright, 2.1);
        private static readonly Pen StaticArcBlockPen = MakeFrozenPen(WidgetTheme.BrushCrimsonBright, 1.25);
        private static readonly Pen StaticArcBlockSelPen = MakeFrozenPen(WidgetTheme.BrushCrimsonBright, 2.1);
        private static readonly Pen StaticTagCyanPen = MakeFrozenPen(WidgetTheme.BrushCyan, 1.4);
        private static readonly Pen StaticTagAllowPen = MakeFrozenPen(WidgetTheme.BrushEmerald, 0.85);
        private static readonly Pen StaticTagLogPen = MakeFrozenPen(WidgetTheme.BrushAmberBright, 0.85);
        private static readonly Pen StaticTagBlockPen = MakeFrozenPen(WidgetTheme.BrushCrimsonBright, 0.85);

        private static readonly Typeface StaticMonoBoldTf = new Typeface(WidgetTheme.FontMono, FontStyles.Normal, FontWeights.Bold, FontStretches.Normal);
        private static readonly Typeface StaticGeoUiTf = new Typeface(WidgetTheme.FontUi, FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal);
        private static readonly Typeface StaticStateTf = new Typeface(WidgetTheme.FontUi, FontStyles.Italic, FontWeights.SemiBold, FontStretches.Normal);

        // Pre-frozen 3D Milky Way Galaxy & Celestial Starfield Brushes (zero per-frame allocations!)
        private static readonly Brush StaticDeepCosmosBg = WidgetTheme.FreezeBrush(Color.FromRgb(3, 6, 14));
        private static readonly Brush StaticPlainGlobeBg = WidgetTheme.FreezeBrush(Color.FromRgb(6, 11, 20));
        private static readonly RadialGradientBrush StaticMwCoreWarmBrush = BuildSoftRadialCloudBrush(Color.FromArgb(62, 255, 204, 132), Color.FromArgb(24, 186, 120, 218), Color.FromArgb(0, 12, 16, 36));
        private static readonly RadialGradientBrush StaticMwCoreVioletBrush = BuildSoftRadialCloudBrush(Color.FromArgb(54, 168, 118, 250), Color.FromArgb(22, 92, 138, 242), Color.FromArgb(0, 8, 14, 32));
        private static readonly RadialGradientBrush StaticMwArmBlueBrush = BuildSoftRadialCloudBrush(Color.FromArgb(44, 96, 165, 250), Color.FromArgb(18, 76, 112, 212), Color.FromArgb(0, 6, 10, 26));
        private static readonly RadialGradientBrush StaticMwArmSilverBrush = BuildSoftRadialCloudBrush(Color.FromArgb(38, 212, 228, 255), Color.FromArgb(14, 125, 162, 232), Color.FromArgb(0, 6, 10, 24));
        private static readonly RadialGradientBrush StaticMwDustRiftBrush = BuildSoftRadialCloudBrush(Color.FromArgb(118, 3, 5, 13), Color.FromArgb(56, 5, 8, 18), Color.FromArgb(0, 5, 8, 18));
        private static readonly RadialGradientBrush StaticEarthAtmosphereBrush = BuildEarthLimbHaloBrush();
        private static readonly Brush[] StaticStarBrushes = new Brush[]
        {
            WidgetTheme.FreezeBrush(Color.FromArgb(238, 186, 224, 255)), // O/B Blue-White
            WidgetTheme.FreezeBrush(Color.FromArgb(245, 246, 250, 255)), // A/F Pure White
            WidgetTheme.FreezeBrush(Color.FromArgb(232, 255, 228, 168)), // G/K Warm Gold
            WidgetTheme.FreezeBrush(Color.FromArgb(218, 255, 194, 198))  // M Soft Rose
        };
        private static readonly Brush StaticStarBrightHaloBrush = WidgetTheme.FreezeBrush(Color.FromArgb(58, 176, 216, 255));
        private static readonly Brush StaticLayerToggleOffBg = WidgetTheme.FreezeBrush(Color.FromArgb(196, 10, 17, 30));
        private static readonly Brush StaticGalaxyOnBg = WidgetTheme.FreezeBrush(Color.FromArgb(215, 34, 22, 68));
        private static readonly Brush StaticGalaxyOnFg = WidgetTheme.FreezeBrush(Color.FromRgb(196, 181, 253));
        private static readonly Brush StaticLonLatOnBg = WidgetTheme.FreezeBrush(Color.FromArgb(215, 12, 42, 72));
        private static readonly Brush StaticLonLatOnFg = WidgetTheme.FreezeBrush(Color.FromRgb(125, 211, 252));
        private static readonly Brush StaticLonLatOutlineBr = WidgetTheme.FreezeBrush(Color.FromRgb(56, 189, 248));
        private static readonly Brush StaticCapitalsOnBg = WidgetTheme.FreezeBrush(Color.FromArgb(210, 52, 40, 12));
        private static readonly Brush StaticCitiesOnBg = WidgetTheme.FreezeBrush(Color.FromArgb(210, 16, 36, 58));
        private static readonly Brush StaticCitiesOnFg = WidgetTheme.FreezeBrush(Color.FromRgb(186, 230, 253));
        private static readonly Brush StaticCitiesOutlineBr = WidgetTheme.FreezeBrush(Color.FromRgb(125, 211, 252));
        private static readonly Brush StaticCountriesOnBg = WidgetTheme.FreezeBrush(Color.FromArgb(210, 10, 42, 46));
        private static readonly Brush StaticLonLatPillBg = WidgetTheme.FreezeBrush(Color.FromArgb(196, 8, 16, 30));
        private static readonly Pen StaticLonLatPillPen = MakeFrozenPen(WidgetTheme.FreezeBrush(Color.FromArgb(138, 56, 189, 248)), 0.75);
        private static readonly Brush StaticLonLatTextBr = WidgetTheme.FreezeBrush(Color.FromRgb(148, 224, 255));
        private static readonly Brush StaticEqTextBr = WidgetTheme.FreezeBrush(Color.FromRgb(103, 232, 249));
        private static readonly Brush StaticGpsReticleHalo = WidgetTheme.FreezeBrush(Color.FromArgb(92, 34, 211, 238));
        private static readonly Pen StaticGpsReticlePen = MakeFrozenPen(WidgetTheme.BrushCyan, 1.65);

        private static RadialGradientBrush BuildSoftRadialCloudBrush(Color center, Color mid, Color outer)
        {
            GradientStopCollection stops = new GradientStopCollection();
            stops.Add(new GradientStop(center, 0.0));
            stops.Add(new GradientStop(mid, 0.46));
            stops.Add(new GradientStop(outer, 1.0));
            RadialGradientBrush b = new RadialGradientBrush(stops);
            b.Center = new Point(0.5, 0.5);
            b.GradientOrigin = new Point(0.5, 0.5);
            b.RadiusX = 0.5;
            b.RadiusY = 0.5;
            b.Freeze();
            return b;
        }

        private static RadialGradientBrush BuildEarthLimbHaloBrush()
        {
            GradientStopCollection stops = new GradientStopCollection();
            stops.Add(new GradientStop(Color.FromArgb(0, 14, 34, 64), 0.0));
            stops.Add(new GradientStop(Color.FromArgb(0, 28, 84, 148), 0.86));
            stops.Add(new GradientStop(Color.FromArgb(88, 56, 189, 248), 0.935));
            stops.Add(new GradientStop(Color.FromArgb(28, 96, 165, 250), 0.972));
            stops.Add(new GradientStop(Color.FromArgb(0, 12, 24, 52), 1.0));
            RadialGradientBrush b = new RadialGradientBrush(stops);
            b.Center = new Point(0.5, 0.5);
            b.GradientOrigin = new Point(0.5, 0.5);
            b.RadiusX = 0.5;
            b.RadiusY = 0.5;
            b.Freeze();
            return b;
        }

        private static RadialGradientBrush BuildFrozenOceanSphereBrush()
        {
            RadialGradientBrush b = new RadialGradientBrush(
                Color.FromRgb(18, 38, 66),
                Color.FromRgb(7, 15, 28));
            b.GradientOrigin = new Point(0.36, 0.32);
            b.Center = new Point(0.45, 0.45);
            b.RadiusX = 0.65;
            b.RadiusY = 0.65;
            b.Freeze();
            return b;
        }

        private static Pen MakeFrozenPen(Brush brush, double thickness)
        {
            Pen p = new Pen(brush, thickness);
            p.Freeze();
            return p;
        }

        public InteractiveWorldGlobeControl(WorldCountryAtlas atlas, bool isDashboardMode)
        {
            _isDashboardMode = isDashboardMode;
            Background = WidgetTheme.FreezeBrush(Color.FromRgb(6, 11, 20));
            ClipToBounds = true;
            Cursor = Cursors.Hand;

            EnsurePrecomputedAtlas(atlas);
            EnsurePrecomputedGalacticSky();
            EnsureNasa4kGalaxyTextureLoaded();
            RenderOptions.SetBitmapScalingMode(this, BitmapScalingMode.HighQuality);

            UserDisplaySettings curSettings = UserDisplaySettings.Current;
            _showGalaxy = curSettings.ShowGlobeGalaxy;
            _showLonLat = curSettings.ShowGlobeLonLat;
            _showCapitals = curSettings.ShowGlobeCapitals;
            _showCities = curSettings.ShowGlobeCities;
            _showCountries = curSettings.ShowGlobeCountries;
            Background = _showGalaxy ? StaticDeepCosmosBg : StaticPlainGlobeBg;

            _renderSurface = new GlobeRenderCanvas
            {
                RenderCallback = RenderGlobeScene
            };
            Children.Add(_renderSurface);

            _popupLayer = new Canvas
            {
                IsHitTestVisible = true,
                ClipToBounds = true
            };
            Children.Add(_popupLayer);

            // Coordinated 2-column non-overlapping top HUD bar (Left: 5 clutter-control layer toggles; Right: angle/zoom + Full Page)
            Grid topHudBar = new Grid
            {
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(8, 6, 8, 0)
            };
            topHudBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            topHudBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            WrapPanel layerCtrls = new WrapPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Top
            };

            _galaxyToggleBtn = WidgetTheme.MakeTacticalButton("✦ Galaxy", StaticGalaxyOnFg, StaticGalaxyOnBg, WidgetTheme.BrushRoyalPurpleOutline, new Thickness(6, 1.5, 6, 1.5));
            _galaxyToggleBtn.MinHeight = 22;
            _galaxyToggleBtn.FontSize = 9.2;
            _galaxyToggleBtn.Margin = new Thickness(0, 0, 3, 2);
            _galaxyToggleBtn.ToolTip = "Toggle 4K NASA Milky Way Galaxy & Celestial Starfield Background (Off by default)";
            _galaxyToggleBtn.Click += delegate { SetGlobeLayerState(!_showGalaxy, _showLonLat, _showCapitals, _showCities, _showCountries, true); };
            layerCtrls.Children.Add(_galaxyToggleBtn);

            _lonLatToggleBtn = WidgetTheme.MakeTacticalButton("Lon/Lat", StaticLonLatOnFg, StaticLonLatOnBg, StaticLonLatOutlineBr, new Thickness(6, 1.5, 6, 1.5));
            _lonLatToggleBtn.MinHeight = 22;
            _lonLatToggleBtn.FontSize = 9.2;
            _lonLatToggleBtn.Margin = new Thickness(0, 0, 3, 2);
            _lonLatToggleBtn.ToolTip = "Toggle Longitude & Latitude Grid Lines and Degree Coordinates (Off by default)";
            _lonLatToggleBtn.Click += delegate { SetGlobeLayerState(_showGalaxy, !_showLonLat, _showCapitals, _showCities, _showCountries, true); };
            layerCtrls.Children.Add(_lonLatToggleBtn);

            _capitalsToggleBtn = WidgetTheme.MakeTacticalButton("★ Capitals", StaticCapTextBr, StaticCapitalsOnBg, StaticCapFill, new Thickness(6, 1.5, 6, 1.5));
            _capitalsToggleBtn.MinHeight = 22;
            _capitalsToggleBtn.FontSize = 9.2;
            _capitalsToggleBtn.Margin = new Thickness(0, 0, 3, 2);
            _capitalsToggleBtn.ToolTip = "Toggle National Capitals (★) Display on 3D Globe";
            _capitalsToggleBtn.Click += delegate { SetGlobeLayerState(_showGalaxy, _showLonLat, !_showCapitals, _showCities, _showCountries, true); };
            layerCtrls.Children.Add(_capitalsToggleBtn);

            _citiesToggleBtn = WidgetTheme.MakeTacticalButton("Cities", StaticCitiesOnFg, StaticCitiesOnBg, StaticCitiesOutlineBr, new Thickness(6, 1.5, 6, 1.5));
            _citiesToggleBtn.MinHeight = 22;
            _citiesToggleBtn.FontSize = 9.2;
            _citiesToggleBtn.Margin = new Thickness(0, 0, 3, 2);
            _citiesToggleBtn.ToolTip = "Toggle Non-Capital City Names & Markers to Reduce Map Clutter";
            _citiesToggleBtn.Click += delegate { SetGlobeLayerState(_showGalaxy, _showLonLat, _showCapitals, !_showCities, _showCountries, true); };
            layerCtrls.Children.Add(_citiesToggleBtn);

            _countriesToggleBtn = WidgetTheme.MakeTacticalButton("Countries", WidgetTheme.BrushCyan, StaticCountriesOnBg, WidgetTheme.BrushCyan, new Thickness(6, 1.5, 6, 1.5));
            _countriesToggleBtn.MinHeight = 22;
            _countriesToggleBtn.FontSize = 9.2;
            _countriesToggleBtn.Margin = new Thickness(0, 0, 3, 2);
            _countriesToggleBtn.ToolTip = "Toggle Country & State Borders Only (Continents Always Remain Visible)";
            _countriesToggleBtn.Click += delegate { SetGlobeLayerState(_showGalaxy, _showLonLat, _showCapitals, _showCities, !_showCountries, true); };
            layerCtrls.Children.Add(_countriesToggleBtn);

            SetColumn(layerCtrls, 0);
            topHudBar.Children.Add(layerCtrls);
            UpdateLayerToggleButtonVisuals();

            Loaded += delegate
            {
                if (!_settingsHooked)
                {
                    UserDisplaySettings.SettingsChanged += OnGlobalSettingsChanged;
                    _settingsHooked = true;
                }
                SyncLayerFlagsFromUserSettings();
                UpdateReadoutText();
            };
            Unloaded += delegate
            {
                if (_settingsHooked)
                {
                    UserDisplaySettings.SettingsChanged -= OnGlobalSettingsChanged;
                    _settingsHooked = false;
                }
            };

            // Sleek non-bulky top-right globe controls (+ / - / Reset / Full Page)
            StackPanel ctrls = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(6, 0, 0, 0)
            };

            _zoomAndAngleReadout = WidgetTheme.MakeSingleLineText("22°N 32°W · 1.0x", 9.2, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            Border readoutPill = new Border
            {
                Background = WidgetTheme.FreezeBrush(Color.FromArgb(205, 10, 17, 30)),
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 2, 6, 2),
                Margin = new Thickness(0, 0, 4, 0),
                VerticalAlignment = VerticalAlignment.Top,
                Child = _zoomAndAngleReadout
            };
            ctrls.Children.Add(readoutPill);

            Button zIn = WidgetTheme.MakeTacticalButton("+", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardBg, WidgetTheme.BrushBorderBright, new Thickness(6.5, 1.5, 6.5, 1.5));
            zIn.MinHeight = 22;
            zIn.Margin = new Thickness(0, 0, 3, 0);
            zIn.ToolTip = "Zoom Globe In (or scroll mouse wheel)";
            zIn.Click += delegate { SetZoom(_zoomFactor * 1.28); };
            ctrls.Children.Add(zIn);

            Button zOut = WidgetTheme.MakeTacticalButton("−", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardBg, WidgetTheme.BrushBorderBright, new Thickness(6.5, 1.5, 6.5, 1.5));
            zOut.MinHeight = 22;
            zOut.Margin = new Thickness(0, 0, 3, 0);
            zOut.ToolTip = "Zoom Globe Out";
            zOut.Click += delegate { SetZoom(_zoomFactor / 1.28); };
            ctrls.Children.Add(zOut);

            Button zReset = WidgetTheme.MakeTacticalButton("↺", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardBg, WidgetTheme.BrushBorder, new Thickness(6.5, 1.5, 6.5, 1.5));
            zReset.MinHeight = 22;
            zReset.Margin = new Thickness(0, 0, 3, 0);
            zReset.ToolTip = "Reset 3D Globe Rotation & Zoom";
            zReset.Click += delegate { ResetOrientation(); };
            ctrls.Children.Add(zReset);

            _fullPageBtn = WidgetTheme.MakeTacticalButton("⤢ Full Page", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardBg, WidgetTheme.BrushBorderBright, new Thickness(6.5, 1.5, 6.5, 1.5));
            _fullPageBtn.MinHeight = 22;
            _fullPageBtn.FontSize = 9.5;
            _fullPageBtn.ToolTip = "Expand World Globe to Full Page (or double-click anywhere on the globe)";
            _fullPageBtn.Click += delegate
            {
                if (OnToggleFullPageRequested != null) OnToggleFullPageRequested();
            };
            ctrls.Children.Add(_fullPageBtn);

            SetColumn(ctrls, 1);
            topHudBar.Children.Add(ctrls);
            Children.Add(topHudBar);

            SizeChanged += delegate
            {
                UpdateReadoutText();
                _renderSurface.InvalidateVisual();
                RebuildActivePopupOverlay();
            };

            MouseWheel += OnGlobeMouseWheel;
            MouseLeftButtonDown += OnGlobeMouseLeftButtonDown;
            MouseMove += OnGlobeMouseMove;
            MouseLeftButtonUp += OnGlobeMouseLeftButtonUp;
            MouseRightButtonUp += OnGlobeMouseRightButtonUp;
            LostMouseCapture += delegate
            {
                _isDragging = false;
                _dragMoved = false;
                _suppressMouseUpAfterDoubleClick = false;
            };
            IsVisibleChanged += delegate
            {
                if (!IsVisible)
                {
                    _isDragging = false;
                    _dragMoved = false;
                    _suppressMouseUpAfterDoubleClick = false;
                    if (IsMouseCaptured)
                    {
                        try { ReleaseMouseCapture(); } catch { }
                    }
                }
            };
        }

        private void OnGlobalSettingsChanged()
        {
            if (!Dispatcher.CheckAccess())
            {
                Dispatcher.BeginInvoke(new Action(SyncLayerFlagsFromUserSettings));
                return;
            }
            SyncLayerFlagsFromUserSettings();
        }

        private void SyncLayerFlagsFromUserSettings()
        {
            UserDisplaySettings s = UserDisplaySettings.Current;
            SetGlobeLayerState(s.ShowGlobeGalaxy, s.ShowGlobeLonLat, s.ShowGlobeCapitals, s.ShowGlobeCities, s.ShowGlobeCountries, false);
        }

        public void SetGlobeLayerState(bool showGalaxy, bool showCapitals, bool showCountries, bool persistToSettings)
        {
            SetGlobeLayerState(showGalaxy, _showLonLat, showCapitals, _showCities, showCountries, persistToSettings);
        }

        public void SetGlobeLayerState(
            bool showGalaxy,
            bool showLonLat,
            bool showCapitals,
            bool showCities,
            bool showCountries,
            bool persistToSettings)
        {
            bool changed = (_showGalaxy != showGalaxy) ||
                           (_showLonLat != showLonLat) ||
                           (_showCapitals != showCapitals) ||
                           (_showCities != showCities) ||
                           (_showCountries != showCountries);

            _showGalaxy = showGalaxy;
            _showLonLat = showLonLat;
            _showCapitals = showCapitals;
            _showCities = showCities;
            _showCountries = showCountries;
            Background = _showGalaxy ? StaticDeepCosmosBg : StaticPlainGlobeBg;
            UpdateLayerToggleButtonVisuals();

            if (!_showCountries && !string.IsNullOrEmpty(_selectedCountryIso2))
            {
                bool isCapPopup = _showCapitals &&
                                  !string.IsNullOrEmpty(_selectedSubRegionDetail) &&
                                  _selectedSubRegionDetail.StartsWith("Capital:", StringComparison.OrdinalIgnoreCase);
                bool isCityPopup = _showCities &&
                                   !string.IsNullOrEmpty(_selectedSubRegionDetail) &&
                                   _selectedSubRegionDetail.StartsWith("City:", StringComparison.OrdinalIgnoreCase);
                if (!isCapPopup && !isCityPopup)
                {
                    _selectedCountryIso2 = "";
                    _selectedSubRegionDetail = "";
                    _selectedCountryAnchorScreenPt = null;
                }
            }
            if (!_showCapitals &&
                !string.IsNullOrEmpty(_selectedSubRegionDetail) &&
                _selectedSubRegionDetail.StartsWith("Capital:", StringComparison.OrdinalIgnoreCase))
            {
                _selectedSubRegionDetail = "";
                if (!_showCountries)
                {
                    _selectedCountryIso2 = "";
                    _selectedCountryAnchorScreenPt = null;
                }
            }
            if (!_showCities &&
                !string.IsNullOrEmpty(_selectedSubRegionDetail) &&
                _selectedSubRegionDetail.StartsWith("City:", StringComparison.OrdinalIgnoreCase))
            {
                _selectedSubRegionDetail = "";
                if (!_showCountries)
                {
                    _selectedCountryIso2 = "";
                    _selectedCountryAnchorScreenPt = null;
                }
            }

            if (persistToSettings && changed)
            {
                UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                {
                    s.GlobeLayersSchemaVersion = UserDisplaySettings.CurrentGlobeLayersSchemaVersion;
                    s.ShowGlobeGalaxy = showGalaxy;
                    s.ShowGlobeLonLat = showLonLat;
                    s.ShowGlobeCapitals = showCapitals;
                    s.ShowGlobeCities = showCities;
                    s.ShowGlobeCountries = showCountries;
                });
            }

            if (changed || !persistToSettings)
            {
                if (_renderSurface != null) _renderSurface.InvalidateVisual();
                if (_popupLayer != null) RebuildActivePopupOverlay();
            }
        }

        private void UpdateLayerToggleButtonVisuals()
        {
            if (_galaxyToggleBtn != null)
            {
                _galaxyToggleBtn.Foreground = _showGalaxy ? StaticGalaxyOnFg : WidgetTheme.BrushTextMuted;
                _galaxyToggleBtn.Background = _showGalaxy ? StaticGalaxyOnBg : StaticLayerToggleOffBg;
                _galaxyToggleBtn.BorderBrush = _showGalaxy ? WidgetTheme.BrushRoyalPurpleOutline : WidgetTheme.BrushBorder;
            }
            if (_lonLatToggleBtn != null)
            {
                _lonLatToggleBtn.Foreground = _showLonLat ? StaticLonLatOnFg : WidgetTheme.BrushTextMuted;
                _lonLatToggleBtn.Background = _showLonLat ? StaticLonLatOnBg : StaticLayerToggleOffBg;
                _lonLatToggleBtn.BorderBrush = _showLonLat ? StaticLonLatOutlineBr : WidgetTheme.BrushBorder;
            }
            if (_capitalsToggleBtn != null)
            {
                _capitalsToggleBtn.Foreground = _showCapitals ? StaticCapTextBr : WidgetTheme.BrushTextMuted;
                _capitalsToggleBtn.Background = _showCapitals ? StaticCapitalsOnBg : StaticLayerToggleOffBg;
                _capitalsToggleBtn.BorderBrush = _showCapitals ? StaticCapFill : WidgetTheme.BrushBorder;
            }
            if (_citiesToggleBtn != null)
            {
                _citiesToggleBtn.Foreground = _showCities ? StaticCitiesOnFg : WidgetTheme.BrushTextMuted;
                _citiesToggleBtn.Background = _showCities ? StaticCitiesOnBg : StaticLayerToggleOffBg;
                _citiesToggleBtn.BorderBrush = _showCities ? StaticCitiesOutlineBr : WidgetTheme.BrushBorder;
            }
            if (_countriesToggleBtn != null)
            {
                _countriesToggleBtn.Foreground = _showCountries ? WidgetTheme.BrushCyan : WidgetTheme.BrushTextMuted;
                _countriesToggleBtn.Background = _showCountries ? StaticCountriesOnBg : StaticLayerToggleOffBg;
                _countriesToggleBtn.BorderBrush = _showCountries ? WidgetTheme.BrushCyan : WidgetTheme.BrushBorder;
            }
        }

        private static double NextDeterministicGaussian(Random rng)
        {
            double u1 = Math.Max(1e-6, rng.NextDouble());
            double u2 = rng.NextDouble();
            return Math.Sqrt(-2.0 * Math.Log(u1)) * Math.Cos(2.0 * Math.PI * u2);
        }

        private static void GalacticToUnitVector(
            double lRad,
            double bRad,
            double gcx, double gcy, double gcz,
            double gex, double gey, double gez,
            double gnx, double gny, double gnz,
            out double vx, out double vy, out double vz)
        {
            double cosB = Math.Cos(bRad);
            double sinB = Math.Sin(bRad);
            double cosL = Math.Cos(lRad);
            double sinL = Math.Sin(lRad);
            double px = cosL * gcx + sinL * gex;
            double py = cosL * gcy + sinL * gey;
            double pz = cosL * gcz + sinL * gez;
            vx = cosB * px + sinB * gnx;
            vy = cosB * py + sinB * gny;
            vz = cosB * pz + sinB * gnz;
            double norm = Math.Sqrt(vx * vx + vy * vy + vz * vz);
            if (norm > 1e-9)
            {
                vx /= norm;
                vy /= norm;
                vz /= norm;
            }
        }

        private static void EnsurePrecomputedGalacticSky()
        {
            lock (AtlasCacheSync)
            {
                if (_cachedGalaxyClouds3D != null && _cachedCelestialStars3D != null) return;

                // Orthonormal 3D Galactic Coordinate Frame (tilted ~58 deg diagonally across the celestial sphere,
                // with the Sagittarius Galactic Core positioned so the Milky Way sweeps behind Earth & rotates 360 deg!)
                double gcx, gcy, gcz;
                LonLatToUnitSphere(168.0, -12.0, out gcx, out gcy, out gcz);

                double rawNx, rawNy, rawNz;
                LonLatToUnitSphere(64.0, 32.0, out rawNx, out rawNy, out rawNz);
                double dotCN = gcx * rawNx + gcy * rawNy + gcz * rawNz;
                double gnx = rawNx - dotCN * gcx;
                double gny = rawNy - dotCN * gcy;
                double gnz = rawNz - dotCN * gcz;
                double normN = Math.Sqrt(gnx * gnx + gny * gny + gnz * gnz);
                gnx /= normN; gny /= normN; gnz /= normN;

                // gEast = gNorth x gCenter
                double gex = gny * gcz - gnz * gcy;
                double gey = gnz * gcx - gnx * gcz;
                double gez = gnx * gcy - gny * gcx;

                Random rng = new Random(0x57535043);
                List<PrecomputedGalaxyCloud3D> clouds = new List<PrecomputedGalaxyCloud3D>(136);

                // 1. Continuous 360-deg Milky Way Spiral Arms, Bright Sagittarius Core, and Great Rift Dark Dust Lanes
                const int bandSteps = 84;
                for (int i = 0; i < bandSteps; i++)
                {
                    double lDeg = -180.0 + (360.0 * i) / bandSteps + (rng.NextDouble() - 0.5) * 3.2;
                    double lRad = lDeg * (Math.PI / 180.0);
                    double coreProx = Math.Exp(-(lDeg * lDeg) / (2.0 * 34.0 * 34.0));
                    double bJitterDeg = NextDeterministicGaussian(rng) * (2.6 + 3.2 * coreProx);
                    double vx, vy, vz;
                    GalacticToUnitVector(lRad, bJitterDeg * (Math.PI / 180.0), gcx, gcy, gcz, gex, gey, gez, gnx, gny, gnz, out vx, out vy, out vz);

                    int pal = Math.Abs(lDeg) < 38.0
                        ? ((i % 2 == 0) ? 0 : 1)
                        : ((i % 3 == 0) ? 3 : 2);
                    double angFactor = (0.14 + 0.11 * coreProx) * (0.85 + 0.35 * rng.NextDouble());
                    clouds.Add(new PrecomputedGalaxyCloud3D
                    {
                        Vx = vx,
                        Vy = vy,
                        Vz = vz,
                        AngularRadiusFactor = angFactor,
                        PaletteIndex = pal
                    });

                    // Secondary outer star-cloud mist & core bulge
                    if (coreProx > 0.25 || (i % 2 == 0))
                    {
                        double bOff = (bJitterDeg + ((i % 2 == 0 ? 1 : -1) * (4.0 + 4.5 * coreProx))) * (Math.PI / 180.0);
                        double svx, svy, svz;
                        GalacticToUnitVector(lRad, bOff, gcx, gcy, gcz, gex, gey, gez, gnx, gny, gnz, out svx, out svy, out svz);
                        clouds.Add(new PrecomputedGalaxyCloud3D
                        {
                            Vx = svx,
                            Vy = svy,
                            Vz = svz,
                            AngularRadiusFactor = angFactor * 0.88,
                            PaletteIndex = coreProx > 0.45 ? 0 : 3
                        });
                    }
                }

                // Subtle Great Rift dark dust lane clouds along the inner Galactic plane (-55..+65 deg) for realistic depth
                for (int d = 0; d < 22; d++)
                {
                    double lDeg = -52.0 + (116.0 * d) / 21.0;
                    double bDeg = Math.Sin(d * 0.7) * 1.6;
                    double dvx, dvy, dvz;
                    GalacticToUnitVector(lDeg * (Math.PI / 180.0), bDeg * (Math.PI / 180.0), gcx, gcy, gcz, gex, gey, gez, gnx, gny, gnz, out dvx, out dvy, out dvz);
                    clouds.Add(new PrecomputedGalaxyCloud3D
                    {
                        Vx = dvx,
                        Vy = dvy,
                        Vz = dvz,
                        AngularRadiusFactor = 0.068 + 0.025 * (d % 3),
                        PaletteIndex = 4
                    });
                }

                // 2. 1,960 Precomputed 3D Celestial Stars (800 Milky Way Galactic Plane Concentration + 1,160 Full 4-pi Deep-Space Field)
                List<PrecomputedCelestialStar3D> stars = new List<PrecomputedCelestialStar3D>(1960);
                for (int s = 0; s < 1960; s++)
                {
                    double lRad;
                    double bRad;
                    bool inMilkyWay = (s < 800);
                    if (inMilkyWay)
                    {
                        // Concentrate extra stars toward the Galactic Core while spanning the full 360-deg Milky Way ring
                        double u = rng.NextDouble();
                        double lDeg = (s < 260)
                            ? (NextDeterministicGaussian(rng) * 36.0)
                            : (-180.0 + u * 360.0);
                        while (lDeg > 180.0) lDeg -= 360.0;
                        while (lDeg < -180.0) lDeg += 360.0;
                        double coreTight = Math.Abs(lDeg) < 42.0 ? 8.8 : 6.4;
                        double bDeg = WidgetTheme.ClampSafe(NextDeterministicGaussian(rng) * coreTight, -26.0, 26.0);
                        lRad = lDeg * (Math.PI / 180.0);
                        bRad = bDeg * (Math.PI / 180.0);
                    }
                    else
                    {
                        lRad = (rng.NextDouble() * 2.0 - 1.0) * Math.PI;
                        bRad = Math.Asin(WidgetTheme.ClampSafe(rng.NextDouble() * 2.0 - 1.0, -1.0, 1.0));
                    }

                    double svx, svy, svz;
                    GalacticToUnitVector(lRad, bRad, gcx, gcy, gcz, gex, gey, gez, gnx, gny, gnz, out svx, out svy, out svz);

                    double magRoll = rng.NextDouble();
                    double pxR = magRoll > 0.982 ? 1.80
                        : (magRoll > 0.93 ? 1.38
                        : (magRoll > 0.74 ? 1.02 : 0.68));
                    double specRoll = rng.NextDouble();
                    int bIdx = specRoll < 0.34 ? 0 : (specRoll < 0.74 ? 1 : (specRoll < 0.91 ? 2 : 3));

                    stars.Add(new PrecomputedCelestialStar3D
                    {
                        Vx = svx,
                        Vy = svy,
                        Vz = svz,
                        PixelRadius = pxR,
                        BrushIndex = bIdx,
                        HasBrightHalo = magRoll > 0.972
                    });
                }

                _cachedGalaxyClouds3D = clouds;
                _cachedCelestialStars3D = stars;
            }
        }

        private static double PositiveMod1(double v)
        {
            double r = v % 1.0;
            return r < 0.0 ? (r + 1.0) : r;
        }

        private static string ResolveNasa4kGalaxyAssetPath()
        {
            string[] roots = new string[]
            {
                AppDomain.CurrentDomain.BaseDirectory,
                System.IO.Path.GetDirectoryName(System.Reflection.Assembly.GetExecutingAssembly().Location)
            };
            for (int r = 0; r < roots.Length; r++)
            {
                string cur = roots[r];
                for (int depth = 0; depth < 4 && !string.IsNullOrEmpty(cur); depth++)
                {
                    string cand = System.IO.Path.Combine(System.IO.Path.Combine(cur, "assets"), "nasa-galaxy-sky-4k.jpg");
                    if (File.Exists(cand))
                    {
                        return cand;
                    }
                    DirectoryInfo parent = Directory.GetParent(cur);
                    cur = parent != null ? parent.FullName : null;
                }
            }
            return null;
        }

        private static void EnsureNasa4kGalaxyTextureLoaded()
        {
            if (_probedNasa4kGalaxyBitmap) return;
            lock (AtlasCacheSync)
            {
                if (_probedNasa4kGalaxyBitmap) return;
                _probedNasa4kGalaxyBitmap = true;
                try
                {
                    string assetPath = ResolveNasa4kGalaxyAssetPath();
                    if (!string.IsNullOrEmpty(assetPath) && File.Exists(assetPath))
                    {
                        BitmapImage bi = new BitmapImage();
                        bi.BeginInit();
                        bi.CacheOption = BitmapCacheOption.OnLoad;
                        bi.CreateOptions = BitmapCreateOptions.IgnoreColorProfile;
                        // Strictly enforce <= 3840x2160 (4K max resolution & Direct3D 9 <= 4096 hardware texture ceiling)
                        bi.DecodePixelWidth = 3840;
                        bi.UriSource = new Uri(assetPath, UriKind.Absolute);
                        bi.EndInit();
                        bi.Freeze();
                        if (bi.PixelWidth > 0 && bi.PixelWidth <= 3840 && bi.PixelHeight > 0 && bi.PixelHeight <= 2160)
                        {
                            _cachedNasa4kGalaxyBitmap = bi;
                        }
                    }
                }
                catch
                {
                    _cachedNasa4kGalaxyBitmap = null;
                }
            }
        }

        private void RenderMilkyWayGalaxyBackground(
            DrawingContext dc,
            double w,
            double h,
            double cx,
            double cy,
            double earthRadius,
            double sinLon,
            double cosLon,
            double sinLat,
            double cosLat)
        {
            Rect skyRect = new Rect(0.0, 0.0, w, h);
            dc.DrawRectangle(StaticDeepCosmosBg, null, skyRect);

            // If zoomed in so far that Earth covers all 4 corners of the viewport, skip background sky work in O(1)!
            double d0 = cx * cx + cy * cy;
            double d1 = (w - cx) * (w - cx) + cy * cy;
            double d2 = cx * cx + (h - cy) * (h - cy);
            double d3 = (w - cx) * (w - cx) + (h - cy) * (h - cy);
            double maxCornerSq = Math.Max(Math.Max(d0, d1), Math.Max(d2, d3));
            double innerOpaqueEarthR = Math.Max(0.0, earthRadius - 2.0);
            double innerEarthSq = innerOpaqueEarthR * innerOpaqueEarthR;
            if (maxCornerSq <= innerEarthSq)
            {
                return;
            }

            RectangleGeometry vpClip = new RectangleGeometry(skyRect);
            vpClip.Freeze();
            dc.PushClip(vpClip);
            try
            {
                double skyScale = Math.Max(w, h) * 0.86;
                EnsureNasa4kGalaxyTextureLoaded();
                BitmapSource nasaTex = _cachedNasa4kGalaxyBitmap;

                if (nasaTex != null)
                {
                    // 1. Hardware-accelerated 4K (3840x2160) NASA Spitzer ssc2006-02a-0 + Universe-Galaxies 360-deg Panorama:
                    //    - Default view (-32W, 22N) centers ssc2006-02a-0's crimson-gold Galactic Center diagonally behind Earth
                    //    - Spins continuously across all 360 deg with zero seam, vertical latitude parallax, and 3D celestial parallactic tilt!
                    double diag = Math.Sqrt(w * w + h * h);
                    double tileW = Math.Max(diag * 2.18, w * 2.08);
                    double tileH = Math.Max(diag * 1.48, tileW * ((double)nasaTex.PixelHeight / Math.Max(1.0, (double)nasaTex.PixelWidth)));
                    double uCenter = PositiveMod1(0.265 + ((-_centerLonDeg - 32.0) / 360.0));
                    double lamRad = _centerLonDeg * (Math.PI / 180.0);
                    double skyRollDeg = -18.5 * Math.Cos(lamRad + 0.56) + (_centerLatDeg * 0.16 * Math.Sin(lamRad + 0.56));
                    double maxVertTravel = Math.Max(24.0, (tileH - diag * 1.04) * 0.44);
                    double vertShift = WidgetTheme.ClampSafe(_centerLatDeg / 80.0, -1.0, 1.0) * maxVertTravel;

                    _lastRenderedGalaxyOffsetU = uCenter;
                    _lastRenderedGalaxyRollDeg = skyRollDeg;

                    double drawY = cy - (tileH * 0.5) + vertShift;
                    double minCoverX = cx - (diag * 0.56);
                    double maxCoverX = cx + (diag * 0.56);
                    double startX = cx - (uCenter * tileW);
                    while (startX > minCoverX)
                    {
                        startX -= tileW;
                    }

                    RotateTransform rollXf = new RotateTransform(skyRollDeg, cx, cy);
                    rollXf.Freeze();
                    dc.PushTransform(rollXf);
                    try
                    {
                        for (double tx = startX; tx < maxCoverX; tx += (tileW - 0.75))
                        {
                            dc.DrawImage(nasaTex, new Rect(tx, drawY, tileW, tileH));
                            _lastRenderedGalaxyCloudCount++;
                        }
                    }
                    finally
                    {
                        dc.Pop();
                    }

                    // Subtle 3D foreground parallax stars over the 4K NASA deep-field mosaic for crisp multi-plane depth during rotation
                    List<PrecomputedCelestialStar3D> fgStars = _cachedCelestialStars3D;
                    if (fgStars != null)
                    {
                        int fgStride = _isDragging ? 12 : 7;
                        for (int i = 0; i < fgStars.Count; i += fgStride)
                        {
                            PrecomputedCelestialStar3D st = fgStars[i];
                            double x1 = st.Vx * cosLon - st.Vz * sinLon;
                            double z1 = st.Vx * sinLon + st.Vz * cosLon;
                            double y2 = st.Vy * cosLat - z1 * sinLat;
                            double rz = st.Vy * sinLat + z1 * cosLat;
                            double starCz = -rz;
                            if (starCz <= 0.04) continue;

                            double inv = skyScale / (0.68 + (starCz + 0.16) * 0.66);
                            double sx = cx + x1 * inv;
                            double sy = cy - y2 * inv;
                            if (sx < -3.0 || sx > w + 3.0 || sy < -3.0 || sy > h + 3.0) continue;

                            double dxE = sx - cx;
                            double dyE = sy - cy;
                            if ((dxE * dxE + dyE * dyE) < innerEarthSq) continue;

                            Point sPt = new Point(sx, sy);
                            if (st.HasBrightHalo && !_isDragging)
                            {
                                dc.DrawEllipse(StaticStarBrightHaloBrush, null, sPt, st.PixelRadius * 2.8, st.PixelRadius * 2.8);
                            }
                            dc.DrawEllipse(StaticStarBrushes[st.BrushIndex], null, sPt, st.PixelRadius, st.PixelRadius);
                            _lastRenderedGalaxyStarCount++;
                        }
                    }
                }
                else
                {
                    // Fallback procedural Milky Way if 4K NASA asset file is absent
                    List<PrecomputedGalaxyCloud3D> clouds = _cachedGalaxyClouds3D;
                    if (clouds != null)
                    {
                        for (int i = 0; i < clouds.Count; i++)
                        {
                            PrecomputedGalaxyCloud3D cl = clouds[i];
                            double x1 = cl.Vx * cosLon - cl.Vz * sinLon;
                            double z1 = cl.Vx * sinLon + cl.Vz * cosLon;
                            double y2 = cl.Vy * cosLat - z1 * sinLat;
                            double rz = cl.Vy * sinLat + z1 * cosLat;
                            double starCz = -rz;
                            if (starCz <= -0.18) continue;

                            double inv = skyScale / (0.72 + (starCz + 0.18) * 0.68);
                            double sx = cx + x1 * inv;
                            double sy = cy - y2 * inv;
                            double cloudR = Math.Min(420.0, Math.Max(28.0, cl.AngularRadiusFactor * inv));
                            if (sx + cloudR < -8.0 || sx - cloudR > w + 8.0 || sy + cloudR < -8.0 || sy - cloudR > h + 8.0) continue;

                            Brush cBr = cl.PaletteIndex == 0 ? StaticMwCoreWarmBrush
                                : (cl.PaletteIndex == 1 ? StaticMwCoreVioletBrush
                                : (cl.PaletteIndex == 2 ? StaticMwArmBlueBrush
                                : (cl.PaletteIndex == 3 ? StaticMwArmSilverBrush : StaticMwDustRiftBrush)));
                            dc.DrawEllipse(cBr, null, new Point(sx, sy), cloudR, cloudR * 0.76);
                            _lastRenderedGalaxyCloudCount++;
                        }
                    }
                    List<PrecomputedCelestialStar3D> stars = _cachedCelestialStars3D;
                    if (stars != null)
                    {
                        int starStride = _isDragging ? 2 : 1;
                        for (int i = 0; i < stars.Count; i += starStride)
                        {
                            PrecomputedCelestialStar3D st = stars[i];
                            double x1 = st.Vx * cosLon - st.Vz * sinLon;
                            double z1 = st.Vx * sinLon + st.Vz * cosLon;
                            double y2 = st.Vy * cosLat - z1 * sinLat;
                            double rz = st.Vy * sinLat + z1 * cosLat;
                            double starCz = -rz;
                            if (starCz <= 0.02) continue;

                            double inv = skyScale / (0.72 + (starCz + 0.18) * 0.68);
                            double sx = cx + x1 * inv;
                            double sy = cy - y2 * inv;
                            if (sx < -3.0 || sx > w + 3.0 || sy < -3.0 || sy > h + 3.0) continue;

                            double dxE = sx - cx;
                            double dyE = sy - cy;
                            if ((dxE * dxE + dyE * dyE) < innerEarthSq) continue;

                            dc.DrawEllipse(StaticStarBrushes[st.BrushIndex], null, new Point(sx, sy), st.PixelRadius, st.PixelRadius);
                            _lastRenderedGalaxyStarCount++;
                        }
                    }
                }

                // Subtle Atmospheric Limb Glow around Earth's horizon against the NASA 4K galaxy backdrop
                if (earthRadius <= 1600.0)
                {
                    double haloR = earthRadius * 1.078;
                    dc.DrawEllipse(StaticEarthAtmosphereBrush, null, new Point(cx, cy), haloR, haloR);
                }
            }
            finally
            {
                dc.Pop();
            }
        }

        private static void EnsurePrecomputedAtlas(WorldCountryAtlas atlas)
        {
            if (atlas == null || atlas.CountryCount == 0) return;
            lock (AtlasCacheSync)
            {
                if (ReferenceEquals(_cachedSourceAtlas, atlas) && _cachedCountries3D != null) return;

                List<PrecomputedCountry3D> list = new List<PrecomputedCountry3D>(atlas.CountryCount);
                IList<WorldCountryFeature> feats = atlas.Features;
                for (int f = 0; f < feats.Count; f++)
                {
                    WorldCountryFeature feat = feats[f];
                    if (feat == null || feat.RingsLonLat100 == null || feat.RingsLonLat100.Count == 0) continue;

                    double lvx, lvy, lvz;
                    LonLatToUnitSphere(feat.LabelLon, feat.LabelLat, out lvx, out lvy, out lvz);

                    PrecomputedCountry3D pc = new PrecomputedCountry3D
                    {
                        Iso2 = feat.Iso2 ?? "",
                        Name = string.IsNullOrEmpty(feat.Name) ? (feat.Iso2 ?? "") : feat.Name,
                        LabelVx = lvx,
                        LabelVy = lvy,
                        LabelVz = lvz,
                        Rings = new List<PrecomputedRing3D>(feat.RingsLonLat100.Count)
                    };

                    for (int r = 0; r < feat.RingsLonLat100.Count; r++)
                    {
                        short[] raw = feat.RingsLonLat100[r];
                        if (raw == null || raw.Length < 6) continue;
                        int nPts = raw.Length / 2;
                        PrecomputedRing3D pr = new PrecomputedRing3D
                        {
                            Vx = new double[nPts],
                            Vy = new double[nPts],
                            Vz = new double[nPts],
                            Count = nPts
                        };
                        for (int i = 0; i < nPts; i++)
                        {
                            double lon = raw[i * 2] / 100.0;
                            double lat = raw[i * 2 + 1] / 100.0;
                            LonLatToUnitSphere(lon, lat, out pr.Vx[i], out pr.Vy[i], out pr.Vz[i]);
                        }
                        pc.Rings.Add(pr);
                    }
                    list.Add(pc);
                }

                // Precompute 4,500+ Sub-National States / Provinces / Prefectures (Admin1) onto 3D unit sphere
                IList<WorldAdmin1Feature> adminFeats = atlas.Admin1Regions;
                int admCap = adminFeats != null ? adminFeats.Count : 0;
                List<PrecomputedAdmin1Region3D> adminList = new List<PrecomputedAdmin1Region3D>(admCap);
                Dictionary<string, List<PrecomputedAdmin1Region3D>> adminByIso =
                    new Dictionary<string, List<PrecomputedAdmin1Region3D>>(StringComparer.OrdinalIgnoreCase);

                if (adminFeats != null)
                {
                    for (int a = 0; a < adminFeats.Count; a++)
                    {
                        WorldAdmin1Feature af = adminFeats[a];
                        if (af == null || af.RingsLonLat100 == null || af.RingsLonLat100.Count == 0) continue;

                        double alvx, alvy, alvz;
                        LonLatToUnitSphere(af.LabelLon, af.LabelLat, out alvx, out alvy, out alvz);
                        double dLon = Math.Abs(af.MaxLon - af.MinLon);
                        if (dLon > 180.0) dLon = 360.0 - dLon;
                        double dLat = Math.Abs(af.MaxLat - af.MinLat);
                        double spanDeg = Math.Max(dLon, dLat);
                        double halfAngRad = Math.Min(Math.PI * 0.48, Math.Max(0.03, (spanDeg * 0.75) * (Math.PI / 180.0)));

                        PrecomputedAdmin1Region3D pa = new PrecomputedAdmin1Region3D
                        {
                            CountryIso2 = (af.CountryIso2 ?? "").Trim().ToUpperInvariant(),
                            Name = (af.Name ?? "").Trim(),
                            LabelVx = alvx,
                            LabelVy = alvy,
                            LabelVz = alvz,
                            SpanDeg = spanDeg,
                            CosBoundRadius = Math.Sin(halfAngRad),
                            Rings = new List<PrecomputedAdmin1Ring3D>(af.RingsLonLat100.Count)
                        };

                        for (int r = 0; r < af.RingsLonLat100.Count; r++)
                        {
                            short[] raw = af.RingsLonLat100[r];
                            if (raw == null || raw.Length < 6) continue;
                            int nPts = raw.Length / 2;
                            PrecomputedAdmin1Ring3D ar = new PrecomputedAdmin1Ring3D
                            {
                                Vx = new float[nPts],
                                Vy = new float[nPts],
                                Vz = new float[nPts],
                                Count = nPts
                            };
                            for (int i = 0; i < nPts; i++)
                            {
                                double vx, vy, vz;
                                LonLatToUnitSphere(raw[i * 2] / 100.0, raw[i * 2 + 1] / 100.0, out vx, out vy, out vz);
                                ar.Vx[i] = (float)vx;
                                ar.Vy[i] = (float)vy;
                                ar.Vz[i] = (float)vz;
                            }
                            pa.Rings.Add(ar);
                        }

                        if (pa.Rings.Count > 0)
                        {
                            adminList.Add(pa);
                            if (!string.IsNullOrEmpty(pa.CountryIso2))
                            {
                                List<PrecomputedAdmin1Region3D> bucket;
                                if (!adminByIso.TryGetValue(pa.CountryIso2, out bucket))
                                {
                                    bucket = new List<PrecomputedAdmin1Region3D>();
                                    adminByIso[pa.CountryIso2] = bucket;
                                }
                                bucket.Add(pa);
                            }
                        }
                    }
                }

                // Precompute 1,248+ World Cities & National Capitals onto 3D unit sphere (Capitals & major cities prioritized)
                IList<WorldCityFeature> cityFeats = atlas.Cities;
                int cityCap = cityFeats != null ? cityFeats.Count : 0;
                List<PrecomputedCity3D> cityList = new List<PrecomputedCity3D>(cityCap);
                Dictionary<string, List<PrecomputedCity3D>> citiesByIso =
                    new Dictionary<string, List<PrecomputedCity3D>>(StringComparer.OrdinalIgnoreCase);
                Dictionary<string, string> capByIso =
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                int capCount = 0;

                if (cityFeats != null)
                {
                    for (int c = 0; c < cityFeats.Count; c++)
                    {
                        WorldCityFeature cf = cityFeats[c];
                        if (cf == null || string.IsNullOrWhiteSpace(cf.Name)) continue;
                        double cvx, cvy, cvz;
                        LonLatToUnitSphere(cf.Lon, cf.Lat, out cvx, out cvy, out cvz);
                        string iso = (cf.CountryIso2 ?? "").Trim().ToUpperInvariant();
                        PrecomputedCity3D pcCity = new PrecomputedCity3D
                        {
                            CountryIso2 = iso,
                            Name = cf.Name.Trim(),
                            Admin1Name = (cf.Admin1Name ?? "").Trim(),
                            Vx = cvx,
                            Vy = cvy,
                            Vz = cvz,
                            ScaleRank = cf.ScaleRank,
                            IsCapital = cf.IsCapital
                        };
                        cityList.Add(pcCity);
                        if (cf.IsCapital)
                        {
                            capCount++;
                            if (!string.IsNullOrEmpty(iso) && !capByIso.ContainsKey(iso))
                            {
                                capByIso[iso] = pcCity.Name;
                            }
                        }
                        if (!string.IsNullOrEmpty(iso))
                        {
                            List<PrecomputedCity3D> cBucket;
                            if (!citiesByIso.TryGetValue(iso, out cBucket))
                            {
                                cBucket = new List<PrecomputedCity3D>();
                                citiesByIso[iso] = cBucket;
                            }
                            cBucket.Add(pcCity);
                        }
                    }
                }

                cityList.Sort(delegate(PrecomputedCity3D a, PrecomputedCity3D b)
                {
                    if (a.IsCapital != b.IsCapital) return a.IsCapital ? -1 : 1;
                    int cmp = a.ScaleRank.CompareTo(b.ScaleRank);
                    return cmp != 0 ? cmp : string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);
                });

                _cachedSourceAtlas = atlas;
                _cachedCountries3D = list;
                _cachedAdmin1All3D = adminList;
                _cachedAdmin1ByIso3D = adminByIso;
                _cachedCitiesAll3D = cityList;
                _cachedCitiesByIso3D = citiesByIso;
                _cachedCapitalNameByIso = capByIso;
                _cachedCapitalTotalCount = capCount;
            }
        }

        private static void LonLatToUnitSphere(double lonDeg, double latDeg, out double vx, out double vy, out double vz)
        {
            double lam = lonDeg * (Math.PI / 180.0);
            double phi = latDeg * (Math.PI / 180.0);
            double cosPhi = Math.Cos(phi);
            vx = cosPhi * Math.Sin(lam);
            vy = Math.Sin(phi);
            vz = cosPhi * Math.Cos(lam);
        }

        public void SetGlobeData(
            Dictionary<string, GlobeCountryMetric> countryMetrics,
            List<GlobeConnectionPoint> connections,
            bool useThermalHeatmapPalette,
            double maxCountryIntensity)
        {
            _countryMetrics = countryMetrics ?? new Dictionary<string, GlobeCountryMetric>(StringComparer.OrdinalIgnoreCase);
            _connections = connections ?? new List<GlobeConnectionPoint>();
            _useThermalHeatmapPalette = useThermalHeatmapPalette;
            _maxCountryIntensity = maxCountryIntensity > 0.0 ? maxCountryIntensity : 1.0;

            _renderSurface.InvalidateVisual();
            RebuildActivePopupOverlay();
        }

        public void RotateByDegrees(double deltaLonDeg, double deltaLatDeg)
        {
            _centerLonDeg = NormalizeLongitude(_centerLonDeg + deltaLonDeg);
            _centerLatDeg = WidgetTheme.ClampSafe(_centerLatDeg + deltaLatDeg, -80.0, 80.0);
            UpdateReadoutText();
            _renderSurface.InvalidateVisual();
            RebuildActivePopupOverlay();
        }

        public void FocusOnCoordinates(double lonDeg, double latDeg, double zoomOptional)
        {
            _centerLonDeg = NormalizeLongitude(lonDeg);
            _centerLatDeg = WidgetTheme.ClampSafe(latDeg, -80.0, 80.0);
            if (zoomOptional >= 1.0)
            {
                _zoomFactor = WidgetTheme.ClampSafe(zoomOptional, 1.0, 14.0);
            }
            UpdateReadoutText();
            _renderSurface.InvalidateVisual();
            RebuildActivePopupOverlay();
        }

        public void ResetOrientation()
        {
            _centerLonDeg = -32.0;
            _centerLatDeg = 22.0;
            _zoomFactor = 1.0;
            _selectedCountryIso2 = "";
            _selectedSubRegionDetail = "";
            _selectedCountryAnchorScreenPt = null;
            _selectedCountryAnchorVx = null;
            _selectedCountryAnchorVy = null;
            _selectedCountryAnchorVz = null;
            _selectedConnection = null;
            _selectedConnectionAnchorScreenPt = null;
            _hasPinnedGpsMarker = false;
            _pinnedGpsContextLabel = "";
            UpdateReadoutText();
            _renderSurface.InvalidateVisual();
            _popupLayer.Children.Clear();
        }

        public void SetZoom(double nextZoom)
        {
            _zoomFactor = WidgetTheme.ClampSafe(nextZoom, 1.0, 14.0);
            UpdateReadoutText();
            _renderSurface.InvalidateVisual();
            RebuildActivePopupOverlay();
        }

        public int ActivePopupChildCount
        {
            get { return _popupLayer != null ? _popupLayer.Children.Count : 0; }
        }

        public void SelectCountryForInspection(string iso2, bool rotateToFaceCountry)
        {
            string cc = (iso2 ?? "").Trim().ToUpperInvariant();
            if (string.IsNullOrEmpty(cc)) return;

            _selectedConnection = null;
            _selectedConnectionAnchorScreenPt = null;
            _selectedCountryIso2 = cc;
            _selectedSubRegionDetail = "";
            _selectedCountryAnchorScreenPt = null;
            _selectedCountryAnchorVx = null;
            _selectedCountryAnchorVy = null;
            _selectedCountryAnchorVz = null;

            List<PrecomputedCountry3D> countries = _cachedCountries3D;
            if (countries != null)
            {
                for (int i = 0; i < countries.Count; i++)
                {
                    if (string.Equals(countries[i].Iso2, cc, StringComparison.OrdinalIgnoreCase))
                    {
                        _selectedCountryAnchorVx = countries[i].LabelVx;
                        _selectedCountryAnchorVy = countries[i].LabelVy;
                        _selectedCountryAnchorVz = countries[i].LabelVz;
                        if (rotateToFaceCountry)
                        {
                            double latRad = Math.Asin(WidgetTheme.ClampSafe(countries[i].LabelVy, -1.0, 1.0));
                            double lonRad = Math.Atan2(countries[i].LabelVx, countries[i].LabelVz);
                            _centerLatDeg = WidgetTheme.ClampSafe(latRad * (180.0 / Math.PI), -80.0, 80.0);
                            _centerLonDeg = NormalizeLongitude(lonRad * (180.0 / Math.PI));
                            UpdateReadoutText();
                        }
                        break;
                    }
                }
            }

            if (!_selectedCountryAnchorVx.HasValue)
            {
                double fallbackVx, fallbackVy, fallbackVz;
                LonLatToUnitSphere(_centerLonDeg, _centerLatDeg, out fallbackVx, out fallbackVy, out fallbackVz);
                _selectedCountryAnchorVx = fallbackVx;
                _selectedCountryAnchorVy = fallbackVy;
                _selectedCountryAnchorVz = fallbackVz;
            }

            _renderSurface.InvalidateVisual();
            RebuildActivePopupOverlay();
        }

        public void SelectConnectionForInspection(GlobeConnectionPoint cp, bool rotateToFaceEndpoint)
        {
            if (cp == null) return;
            _selectedConnection = cp;
            _selectedCountryIso2 = cp.CountryCode ?? "";
            _selectedCountryAnchorScreenPt = null;
            if (rotateToFaceEndpoint)
            {
                _centerLonDeg = NormalizeLongitude(cp.Longitude);
                _centerLatDeg = WidgetTheme.ClampSafe(cp.Latitude, -80.0, 80.0);
                UpdateReadoutText();
            }

            double w = Math.Max(220.0, ActualWidth > 10 ? ActualWidth : 640.0);
            double h = Math.Max(160.0, ActualHeight > 10 ? ActualHeight : 380.0);
            double radius = Math.Max(42.0, (Math.Min(w, h - 18.0) * 0.46)) * _zoomFactor;
            double cx = w * 0.5;
            double cy = (h - 10.0) * 0.5;
            double lam0 = _centerLonDeg * (Math.PI / 180.0);
            double phi0 = _centerLatDeg * (Math.PI / 180.0);
            double tvx, tvy, tvz, tsx, tsy, trz;
            LonLatToUnitSphere(cp.Longitude, cp.Latitude, out tvx, out tvy, out tvz);
            ProjectUnitVector(tvx, tvy, tvz, Math.Sin(lam0), Math.Cos(lam0), Math.Sin(phi0), Math.Cos(phi0), cx, cy, radius, out tsx, out tsy, out trz);
            _selectedConnectionAnchorScreenPt = trz >= 0.0 ? (Point?)new Point(tsx, tsy) : new Point(cx, cy);

            _renderSurface.InvalidateVisual();
            RebuildActivePopupOverlay();
        }

        public ContextMenu CreateContextMenuForConnectionForVerify(GlobeConnectionPoint cp)
        {
            return BuildConnectionUniversalContextMenu(cp);
        }

        private void UpdateReadoutText()
        {
            if (_zoomAndAngleReadout == null) return;
            string ns = _centerLatDeg >= 0 ? (_centerLatDeg.ToString("0", CultureInfo.InvariantCulture) + "°N") : ((-_centerLatDeg).ToString("0", CultureInfo.InvariantCulture) + "°S");
            string ew = _centerLonDeg >= 0 ? (_centerLonDeg.ToString("0", CultureInfo.InvariantCulture) + "°E") : ((-_centerLonDeg).ToString("0", CultureInfo.InvariantCulture) + "°W");
            double aw = ActualWidth > 10.0 ? ActualWidth : (Width > 10.0 ? Width : 640.0);
            if (aw < 760.0)
            {
                _zoomAndAngleReadout.Text = string.Format(CultureInfo.InvariantCulture, "{0} {1} · {2:0.0}x", ns, ew, _zoomFactor);
            }
            else
            {
                _zoomAndAngleReadout.Text = string.Format(CultureInfo.InvariantCulture, "3D Globe · {0} {1} · {2:0.0}x", ns, ew, _zoomFactor);
            }
        }

        private static double NormalizeLongitude(double lon)
        {
            while (lon > 180.0) lon -= 360.0;
            while (lon < -180.0) lon += 360.0;
            return lon;
        }

        private void ProjectUnitVector(
            double vx, double vy, double vz,
            double sinLon, double cosLon, double sinLat, double cosLat,
            double cx, double cy, double radius,
            out double sx, out double sy, out double rz)
        {
            // Rotate by -_centerLonDeg around Y axis
            double x1 = vx * cosLon - vz * sinLon;
            double z1 = vx * sinLon + vz * cosLon;
            double y1 = vy;

            // Tilt by -_centerLatDeg around X axis
            double y2 = y1 * cosLat - z1 * sinLat;
            rz = y1 * sinLat + z1 * cosLat;

            sx = cx + (x1 * radius);
            sy = cy - (y2 * radius);
        }

        private static Geometry BuildSafeGlobeOceanAndClip(DrawingContext dc, double cx, double cy, double radius, double w, double h)
        {
            // Prevent Direct3D 9 / GPU TDR crashes (VIDEO_ENGINE_TIMEOUT_DETECTED) at high zoom (radius up to 6,000+ px):
            // Never push an unbounded 12,000x12,000 EllipseGeometry curved stencil mask onto WPF's D3D9 render target!
            double d0 = (0.0 - cx) * (0.0 - cx) + (0.0 - cy) * (0.0 - cy);
            double d1 = (w - cx) * (w - cx) + (0.0 - cy) * (0.0 - cy);
            double d2 = (0.0 - cx) * (0.0 - cx) + (h - cy) * (h - cy);
            double d3 = (w - cx) * (w - cx) + (h - cy) * (h - cy);
            double maxCornerDistSq = Math.Max(Math.Max(d0, d1), Math.Max(d2, d3));
            double radSq = radius * radius;

            if (maxCornerDistSq <= radSq)
            {
                // All 4 viewport corners sit strictly inside the zoomed globe sphere -> fast rectangular scissor clip!
                Rect viewRect = new Rect(0.0, 0.0, w, h);
                dc.DrawRectangle(OceanZoomFillBrush, null, viewRect);
                RectangleGeometry rectClip = new RectangleGeometry(viewRect);
                rectClip.Freeze();
                return rectClip;
            }

            if (radius > 1600.0)
            {
                // Partial curved limb intersects viewport at high zoom: build a viewport-intersected 144-gon bounded strictly to (w, h)
                StreamGeometry discPoly = new StreamGeometry();
                const int segs = 144;
                using (StreamGeometryContext sCtx = discPoly.Open())
                {
                    sCtx.BeginFigure(new Point(cx + radius, cy), true, true);
                    for (int s = 1; s < segs; s++)
                    {
                        double ang = (2.0 * Math.PI * s) / segs;
                        sCtx.LineTo(new Point(cx + Math.Cos(ang) * radius, cy + Math.Sin(ang) * radius), true, false);
                    }
                }
                discPoly.Freeze();

                RectangleGeometry vpGeo = new RectangleGeometry(new Rect(-2.0, -2.0, w + 4.0, h + 4.0));
                vpGeo.Freeze();
                CombinedGeometry boundedClip = new CombinedGeometry(GeometryCombineMode.Intersect, vpGeo, discPoly);
                boundedClip.Freeze();
                dc.DrawGeometry(OceanZoomFillBrush, StaticOceanRimPen, boundedClip);
                return boundedClip;
            }

            dc.DrawEllipse(StaticOceanSphereBrush, StaticOceanRimPen, new Point(cx, cy), radius, radius);
            EllipseGeometry globeClip = new EllipseGeometry(new Point(cx, cy), radius, radius);
            globeClip.Freeze();
            return globeClip;
        }

        private void AppendHorizonRimArc(List<Point> pts, Point exitPt, Point enterPt, double cx, double cy, double radius, ref double minX, ref double maxX, ref double minY, ref double maxY)
        {
            double a0 = Math.Atan2(exitPt.Y - cy, exitPt.X - cx);
            double a1 = Math.Atan2(enterPt.Y - cy, enterPt.X - cx);
            double diff = a1 - a0;
            while (diff > Math.PI) diff -= 2.0 * Math.PI;
            while (diff < -Math.PI) diff += 2.0 * Math.PI;

            int steps = Math.Min(48, Math.Max(1, (int)Math.Ceiling(Math.Abs(diff) / (Math.PI / 36.0))));
            for (int s = 1; s < steps; s++)
            {
                double ang = a0 + (diff * s) / steps;
                double rx = cx + Math.Cos(ang) * radius;
                double ry = cy + Math.Sin(ang) * radius;
                pts.Add(new Point(rx, ry));
                if (rx < minX) minX = rx;
                if (rx > maxX) maxX = rx;
                if (ry < minY) minY = ry;
                if (ry > maxY) maxY = ry;
            }
        }

        private Point InterpolateHorizonCrossing(
            double xPrev, double yPrev, double rzPrev,
            double xCur, double yCur, double rzCur,
            double cx, double cy, double radius)
        {
            double denom = rzPrev - rzCur;
            double t = Math.Abs(denom) > 1e-6 ? (rzPrev / denom) : 0.5;
            if (t < 0.0) t = 0.0;
            else if (t > 1.0) t = 1.0;
            double ix = xPrev + (xCur - xPrev) * t;
            double iy = yPrev + (yCur - yPrev) * t;
            double dx = ix - cx;
            double dy = iy - cy;
            double dist = Math.Sqrt(dx * dx + dy * dy);
            if (dist > 0.001)
            {
                ix = cx + (dx / dist) * radius;
                iy = cy + (dy / dist) * radius;
            }
            return new Point(ix, iy);
        }

        private void RenderGlobeScene(DrawingContext dc, double w, double h)
        {
            if (w < 16.0 || h < 16.0 || double.IsNaN(w) || double.IsNaN(h)) return;
            _hitCountries.Clear();
            _hitPins.Clear();
            _hitCities.Clear();
            _lastRenderedStateBorderCount = 0;
            _lastRenderedCityMarkerCount = 0;
            _lastRenderedCapitalMarkerCount = 0;
            _lastRenderedCityLabelCount = 0;
            _lastRenderedCapitalLabelCount = 0;
            _lastRenderedGeoLabelCount = 0;
            _lastRenderedCountryPolygonCount = 0;
            _lastRenderedCountryBorderCount = 0;
            _lastRenderedLonLatLineCount = 0;
            _lastRenderedLonLatLabelCount = 0;
            _lastRenderedGalaxyCloudCount = 0;
            _lastRenderedGalaxyStarCount = 0;

            double baseRadius = Math.Max(42.0, (Math.Min(w, h - 18.0) * 0.46));
            double radius = baseRadius * _zoomFactor;
            double cx = w * 0.5;
            double cy = (h - 10.0) * 0.5;

            double lam0 = _centerLonDeg * (Math.PI / 180.0);
            double phi0 = _centerLatDeg * (Math.PI / 180.0);
            double sinLon = Math.Sin(lam0);
            double cosLon = Math.Cos(lam0);
            double sinLat = Math.Sin(phi0);
            double cosLat = Math.Cos(phi0);

            // 0. 3D Milky Way Galaxy & Celestial Sphere Background (rotates in 3D spherical lockstep as the globe spins!)
            if (_showGalaxy)
            {
                RenderMilkyWayGalaxyBackground(dc, w, h, cx, cy, radius, sinLon, cosLon, sinLat, cosLat);
            }

            // 1. 3D Spherical Ocean Disc + TDR-Safe Viewport-Bounded Clip
            Geometry safeGlobeClip = BuildSafeGlobeOceanAndClip(dc, cx, cy, radius, w, h);
            dc.PushClip(safeGlobeClip);

            try
            {
                // 2. Continents & Sovereign Landmasses on Visible Front Hemisphere:
                //    Continents ALWAYS render so the world landmasses never disappear; the "Countries" toggle controls ONLY country & state border lines!
                List<PrecomputedCountry3D> countries = _cachedCountries3D;
                HashSet<string> visibleFrontCountryIsos = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (countries != null)
                {
                    for (int f = 0; f < countries.Count; f++)
                    {
                        PrecomputedCountry3D pc = countries[f];
                        List<Point[]> hitRings = !_isDragging ? new List<Point[]>() : null;
                        double minX = double.MaxValue, minY = double.MaxValue, maxX = double.MinValue, maxY = double.MinValue;
                        bool drewAnyRing = false;

                        StreamGeometry cGeo = new StreamGeometry();
                        using (StreamGeometryContext ctx = cGeo.Open())
                        {
                            for (int r = 0; r < pc.Rings.Count; r++)
                            {
                                PrecomputedRing3D ring = pc.Rings[r];
                                if (ring.Count < 3) continue;

                                int stride = (_isDragging && ring.Count > 96) ? 2 : 1;
                                List<Point> visPts = new List<Point>((ring.Count / stride) + 16);
                                double ringMinX = double.MaxValue, ringMinY = double.MaxValue, ringMaxX = double.MinValue, ringMaxY = double.MinValue;

                                double firstSx, firstSy, firstRz;
                                ProjectUnitVector(ring.Vx[0], ring.Vy[0], ring.Vz[0], sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out firstSx, out firstSy, out firstRz);
                                double prevSx = firstSx, prevSy = firstSy, prevRz = firstRz;
                                bool prevVis = prevRz >= 0.0;
                                bool hasExitPt = false;
                                Point lastExitPt = default(Point);
                                Point firstEnterPt = default(Point);
                                bool startedBehind = !prevVis;
                                bool sawHorizonCrossing = false;

                                if (prevVis)
                                {
                                    visPts.Add(new Point(prevSx, prevSy));
                                    if (prevSx < ringMinX) ringMinX = prevSx;
                                    if (prevSx > ringMaxX) ringMaxX = prevSx;
                                    if (prevSy < ringMinY) ringMinY = prevSy;
                                    if (prevSy > ringMaxY) ringMaxY = prevSy;
                                }

                                for (int i = stride; i < ring.Count; i += stride)
                                {
                                    double sx, sy, rz;
                                    ProjectUnitVector(ring.Vx[i], ring.Vy[i], ring.Vz[i], sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out sx, out sy, out rz);
                                    bool curVis = rz >= 0.0;

                                    if (prevVis && curVis)
                                    {
                                        visPts.Add(new Point(sx, sy));
                                        if (sx < ringMinX) ringMinX = sx;
                                        if (sx > ringMaxX) ringMaxX = sx;
                                        if (sy < ringMinY) ringMinY = sy;
                                        if (sy > ringMaxY) ringMaxY = sy;
                                    }
                                    else if (prevVis && !curVis)
                                    {
                                        Point exitPt = InterpolateHorizonCrossing(prevSx, prevSy, prevRz, sx, sy, rz, cx, cy, radius);
                                        visPts.Add(exitPt);
                                        if (exitPt.X < ringMinX) ringMinX = exitPt.X;
                                        if (exitPt.X > ringMaxX) ringMaxX = exitPt.X;
                                        if (exitPt.Y < ringMinY) ringMinY = exitPt.Y;
                                        if (exitPt.Y > ringMaxY) ringMaxY = exitPt.Y;
                                        lastExitPt = exitPt;
                                        hasExitPt = true;
                                        sawHorizonCrossing = true;
                                    }
                                    else if (!prevVis && curVis)
                                    {
                                        Point enterPt = InterpolateHorizonCrossing(prevSx, prevSy, prevRz, sx, sy, rz, cx, cy, radius);
                                        if (hasExitPt)
                                        {
                                            AppendHorizonRimArc(visPts, lastExitPt, enterPt, cx, cy, radius, ref ringMinX, ref ringMaxX, ref ringMinY, ref ringMaxY);
                                        }
                                        else if (startedBehind && !sawHorizonCrossing)
                                        {
                                            firstEnterPt = enterPt;
                                        }
                                        visPts.Add(enterPt);
                                        visPts.Add(new Point(sx, sy));
                                        if (enterPt.X < ringMinX) ringMinX = enterPt.X;
                                        if (enterPt.X > ringMaxX) ringMaxX = enterPt.X;
                                        if (enterPt.Y < ringMinY) ringMinY = enterPt.Y;
                                        if (enterPt.Y > ringMaxY) ringMaxY = enterPt.Y;
                                        if (sx < ringMinX) ringMinX = sx;
                                        if (sx > ringMaxX) ringMaxX = sx;
                                        if (sy < ringMinY) ringMinY = sy;
                                        if (sy > ringMaxY) ringMaxY = sy;
                                        sawHorizonCrossing = true;
                                    }

                                    prevSx = sx;
                                    prevSy = sy;
                                    prevRz = rz;
                                    prevVis = curVis;
                                }

                                // Close final edge back to vertex 0 across horizon if needed
                                bool firstVis = firstRz >= 0.0;
                                if (prevVis && !firstVis)
                                {
                                    Point exitPt = InterpolateHorizonCrossing(prevSx, prevSy, prevRz, firstSx, firstSy, firstRz, cx, cy, radius);
                                    visPts.Add(exitPt);
                                    lastExitPt = exitPt;
                                    hasExitPt = true;
                                }
                                else if (!prevVis && firstVis)
                                {
                                    Point enterPt = InterpolateHorizonCrossing(prevSx, prevSy, prevRz, firstSx, firstSy, firstRz, cx, cy, radius);
                                    if (hasExitPt)
                                    {
                                        AppendHorizonRimArc(visPts, lastExitPt, enterPt, cx, cy, radius, ref ringMinX, ref ringMaxX, ref ringMinY, ref ringMaxY);
                                        hasExitPt = false;
                                    }
                                    visPts.Add(enterPt);
                                }

                                if (startedBehind && hasExitPt && sawHorizonCrossing && (Math.Abs(firstEnterPt.X) > 0.001 || Math.Abs(firstEnterPt.Y) > 0.001))
                                {
                                    AppendHorizonRimArc(visPts, lastExitPt, firstEnterPt, cx, cy, radius, ref ringMinX, ref ringMaxX, ref ringMinY, ref ringMaxY);
                                }

                                if (visPts.Count < 3) continue;
                                if (ringMaxX < -16.0 || ringMinX > w + 16.0 || ringMaxY < -16.0 || ringMinY > h + 16.0) continue;

                                if (ringMinX < minX) minX = ringMinX;
                                if (ringMaxX > maxX) maxX = ringMaxX;
                                if (ringMinY < minY) minY = ringMinY;
                                if (ringMaxY > maxY) maxY = ringMaxY;

                                drewAnyRing = true;
                                ctx.BeginFigure(visPts[0], true, true);
                                for (int p = 1; p < visPts.Count; p++)
                                {
                                    ctx.LineTo(visPts[p], true, false);
                                }
                                if (hitRings != null)
                                {
                                    hitRings.Add(visPts.ToArray());
                                }
                            }
                        }

                        if (!drewAnyRing) continue;
                        cGeo.Freeze();

                        GlobeCountryMetric metric;
                        bool hasMetric = _countryMetrics.TryGetValue(pc.Iso2, out metric) &&
                                         (metric.TotalCallouts > 0 || metric.TotalBytes > 0 || metric.AllowedCount > 0 || metric.BlockedCount > 0 || metric.LoggedCount > 0);
                        bool isSelected = _showCountries && string.Equals(pc.Iso2, _selectedCountryIso2, StringComparison.OrdinalIgnoreCase);

                        Brush fill = IdleLandFill;
                        Pen borderPen = isSelected ? StaticSelCountryPen : StaticIdleLandPen;

                        if (hasMetric)
                        {
                            if (_useThermalHeatmapPalette)
                            {
                                double mVal = Math.Max(metric.TotalBytes, (long)metric.TotalCallouts * 64L);
                                if (metric.TotalBytes <= 0 && metric.TotalCallouts > 0) mVal = metric.TotalCallouts;
                                double t01 = ComputeLog01(mVal, _maxCountryIntensity);
                                Brush strokeBr;
                                EvaluateThermalColors(t01, metric.IsBlockedJurisdiction || metric.BlockedCount > 0, out fill, out strokeBr);
                                borderPen = isSelected ? StaticSelCountryPen : MakeFrozenPen(strokeBr, 1.05);
                            }
                            else
                            {
                                if (metric.BlockedCount > 0 || metric.IsBlockedJurisdiction)
                                {
                                    fill = DashBlockFill;
                                    borderPen = isSelected ? StaticSelCountryPen : StaticDashBlockPen;
                                }
                                else if (metric.LoggedCount > 0)
                                {
                                    fill = DashLogFill;
                                    borderPen = isSelected ? StaticSelCountryPen : StaticDashLogPen;
                                }
                                else
                                {
                                    fill = DashAllowFill;
                                    borderPen = isSelected ? StaticSelCountryPen : StaticDashAllowPen;
                                }
                            }
                        }

                        Pen pen;
                        if (_showCountries)
                        {
                            pen = borderPen;
                            _lastRenderedCountryBorderCount++;
                        }
                        else
                        {
                            // Continents-only mode: fuse adjacent countries into seamless border-free continents with zero anti-aliasing seams!
                            pen = ReferenceEquals(fill, IdleLandFill) ? StaticSeamlessIdleLandPen : MakeFrozenPen(fill, 0.55);
                        }

                        dc.DrawGeometry(fill, pen, cGeo);
                        _lastRenderedCountryPolygonCount++;
                        if (!string.IsNullOrEmpty(pc.Iso2)) visibleFrontCountryIsos.Add(pc.Iso2);

                        if (hitRings != null && hitRings.Count > 0)
                        {
                            _hitCountries.Add(new ProjectedCountryPoly
                            {
                                Iso2 = pc.Iso2,
                                Name = pc.Name,
                                ScreenRings = hitRings,
                                Bounds = new Rect(minX, minY, Math.Max(1.0, maxX - minX), Math.Max(1.0, maxY - minY))
                            });
                        }
                    }
                }

                // 3a. Curved 3D Longitude & Latitude Grid + Real-World Degree Coordinates (Off by default; draws cleanly across both oceans & continents when enabled!)
                List<Rect> lonLatReservedRects = null;
                if (_showLonLat)
                {
                    lonLatReservedRects = new List<Rect>(24);
                    RenderLongitudeLatitudeOverlay(dc, w, h, cx, cy, radius, sinLon, cosLon, sinLat, cosLat, lonLatReservedRects);
                }

                // 3b. Sub-National State / Province / Prefecture Boundaries (Rendered when Countries borders toggle is ON)
                List<ProjectedStateLabelCandidate> stateLabelCandidates = (!_isDragging && _showCountries) ? new List<ProjectedStateLabelCandidate>() : null;
                Dictionary<string, List<PrecomputedAdmin1Region3D>> adminByIso = _showCountries ? _cachedAdmin1ByIso3D : null;
                if (adminByIso != null && visibleFrontCountryIsos.Count > 0)
                {
                    StreamGeometry generalAdminGeo = new StreamGeometry();
                    StreamGeometry selectedAdminGeo = new StreamGeometry();
                    bool hasGeneralAdmin = false;
                    bool hasSelectedAdmin = false;
                    double minSpanAtZoom = _zoomFactor >= 1.75 ? 0.0 : (_zoomFactor >= 1.25 ? 0.25 : 0.55);

                    using (StreamGeometryContext genCtx = generalAdminGeo.Open())
                    using (StreamGeometryContext selCtx = selectedAdminGeo.Open())
                    {
                        foreach (string visIso in visibleFrontCountryIsos)
                        {
                            List<PrecomputedAdmin1Region3D> regions;
                            if (!adminByIso.TryGetValue(visIso, out regions) || regions == null || regions.Count == 0) continue;
                            bool isSelCountry = string.Equals(visIso, _selectedCountryIso2, StringComparison.OrdinalIgnoreCase);
                            bool hasCountryTraffic = _countryMetrics.ContainsKey(visIso) || string.Equals(visIso, "US", StringComparison.OrdinalIgnoreCase);

                            for (int ai = 0; ai < regions.Count; ai++)
                            {
                                PrecomputedAdmin1Region3D reg = regions[ai];
                                if (!isSelCountry && !hasCountryTraffic && reg.SpanDeg < minSpanAtZoom) continue;

                                double lsx, lsy, lrz;
                                ProjectUnitVector(reg.LabelVx, reg.LabelVy, reg.LabelVz, sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out lsx, out lsy, out lrz);
                                if (lrz < -(reg.CosBoundRadius + 0.08)) continue; // Whole state/province is on back hemisphere

                                // Fast screen-space bounding-circle cull for high-zoom 60+ FPS performance without dropping any vertex fidelity!
                                double statePxBound = Math.Max(24.0, reg.CosBoundRadius * radius * 1.45);
                                if (lsx + statePxBound < -20.0 || lsx - statePxBound > w + 20.0 ||
                                    lsy + statePxBound < -20.0 || lsy - statePxBound > h + 20.0)
                                {
                                    continue;
                                }

                                StreamGeometryContext targetCtx = isSelCountry ? selCtx : genCtx;
                                bool drewState = false;

                                for (int ri = 0; ri < reg.Rings.Count; ri++)
                                {
                                    PrecomputedAdmin1Ring3D ar = reg.Rings[ri];
                                    if (ar.Count < 3) continue;

                                    // Never decimate <= 72-vertex state rings (CT, DE, NJ, MD, DC, RI, MA, CA, WA, VA) so coastlines & state borders never shift!
                                    int regStride = (!_isDragging || ar.Count <= 72) ? 1 : 2;
                                    bool openSeg = false;
                                    double pSx = 0.0, pSy = 0.0, pRz = -1.0;
                                    bool hasPrev = false;

                                    for (int vi = 0; vi < ar.Count; vi += regStride)
                                    {
                                        double sx, sy, rz;
                                        ProjectUnitVector(ar.Vx[vi], ar.Vy[vi], ar.Vz[vi], sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out sx, out sy, out rz);
                                        if (rz >= 0.0)
                                        {
                                            if (!openSeg)
                                            {
                                                if (hasPrev && pRz < 0.0)
                                                {
                                                    Point enterPt = InterpolateHorizonCrossing(pSx, pSy, pRz, sx, sy, rz, cx, cy, radius);
                                                    targetCtx.BeginFigure(enterPt, false, false);
                                                    targetCtx.LineTo(new Point(sx, sy), true, false);
                                                }
                                                else
                                                {
                                                    targetCtx.BeginFigure(new Point(sx, sy), false, false);
                                                }
                                                openSeg = true;
                                                drewState = true;
                                            }
                                            else
                                            {
                                                targetCtx.LineTo(new Point(sx, sy), true, false);
                                            }
                                        }
                                        else
                                        {
                                            if (openSeg && hasPrev && pRz >= 0.0)
                                            {
                                                Point exitPt = InterpolateHorizonCrossing(pSx, pSy, pRz, sx, sy, rz, cx, cy, radius);
                                                targetCtx.LineTo(exitPt, true, false);
                                            }
                                            openSeg = false;
                                        }
                                        pSx = sx;
                                        pSy = sy;
                                        pRz = rz;
                                        hasPrev = true;
                                    }
                                    if (openSeg)
                                    {
                                        int lastIdx = ar.Count - 1;
                                        double esx, esy, erz;
                                        ProjectUnitVector(ar.Vx[lastIdx], ar.Vy[lastIdx], ar.Vz[lastIdx], sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out esx, out esy, out erz);
                                        if (erz >= 0.0) targetCtx.LineTo(new Point(esx, esy), true, false);
                                    }
                                }

                                if (drewState)
                                {
                                    _lastRenderedStateBorderCount++;
                                    if (isSelCountry) hasSelectedAdmin = true;
                                    else hasGeneralAdmin = true;

                                    if (stateLabelCandidates != null && lrz >= 0.16 && !string.IsNullOrEmpty(reg.Name))
                                    {
                                        double pxSpan = (reg.SpanDeg * (Math.PI / 180.0)) * radius * Math.Max(0.35, lrz);
                                        double reqPx = isSelCountry ? 20.0 : (_zoomFactor >= 2.0 ? 26.0 : 38.0);
                                        if ((isSelCountry || _zoomFactor >= 1.35 || (_isFullPageExpanded && _zoomFactor >= 1.15) || pxSpan >= 44.0) &&
                                            pxSpan >= reqPx &&
                                            lsx > 16 && lsx < w - 16 && lsy > 16 && lsy < h - 30)
                                        {
                                            stateLabelCandidates.Add(new ProjectedStateLabelCandidate
                                            {
                                                State = reg,
                                                ScreenX = lsx,
                                                ScreenY = lsy,
                                                PixelSpan = pxSpan,
                                                IsSelectedCountry = isSelCountry
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if (hasGeneralAdmin)
                    {
                        generalAdminGeo.Freeze();
                        dc.DrawGeometry(null, _zoomFactor >= 1.8 ? StaticGenAdminPenHigh : StaticGenAdminPenLow, generalAdminGeo);
                    }
                    if (hasSelectedAdmin)
                    {
                        selectedAdminGeo.Freeze();
                        dc.DrawGeometry(null, StaticSelAdminPen, selectedAdminGeo);
                    }
                }

                // 3c. National Capitals (★) & Cities (•) Markers on Front Hemisphere (1,248+ built-in cities & capitals)
                List<ProjectedCityCandidate> visibleCities = new List<ProjectedCityCandidate>();
                List<PrecomputedCity3D> allCities = _cachedCitiesAll3D;
                if (allCities != null && allCities.Count > 0)
                {
                    int maxRankAtZoom = _zoomFactor >= 3.4 ? 10
                        : (_zoomFactor >= 2.4 ? 8
                        : (_zoomFactor >= 1.75 ? 6
                        : (_zoomFactor >= 1.30 ? 4
                        : (_isFullPageExpanded ? 3 : 2))));

                    for (int ci = 0; ci < allCities.Count; ci++)
                    {
                        PrecomputedCity3D city = allCities[ci];
                        if (city.IsCapital && !_showCapitals) continue;
                        if (!city.IsCapital && !_showCities) continue;
                        bool inSelCountry = !string.IsNullOrEmpty(_selectedCountryIso2) &&
                                            string.Equals(city.CountryIso2, _selectedCountryIso2, StringComparison.OrdinalIgnoreCase);
                        int allowedRank = inSelCountry ? Math.Max(maxRankAtZoom, 8) : maxRankAtZoom;
                        if (!city.IsCapital && city.ScaleRank > allowedRank) continue;

                        double csx, csy, crz;
                        ProjectUnitVector(city.Vx, city.Vy, city.Vz, sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out csx, out csy, out crz);
                        if (crz < 0.08) continue;
                        if (csx < 6 || csx > w - 6 || csy < 6 || csy > h - 24) continue;

                        if (city.IsCapital)
                        {
                            _lastRenderedCapitalMarkerCount++;
                            double capR = inSelCountry ? 3.5 : (_zoomFactor >= 1.8 ? 3.1 : 2.6);
                            dc.DrawEllipse(StaticCapHalo, null, new Point(csx, csy), capR + 2.4, capR + 2.4);
                            dc.DrawEllipse(StaticCapFill, StaticCapRim, new Point(csx, csy), capR, capR);
                        }
                        else
                        {
                            _lastRenderedCityMarkerCount++;
                            double ctR = inSelCountry ? 2.4 : (_zoomFactor >= 2.0 ? 2.2 : 1.75);
                            dc.DrawEllipse(StaticCityFill, StaticCityRim, new Point(csx, csy), ctR, ctR);
                        }

                        if (!_isDragging)
                        {
                            GlobeCountryMetric cm;
                            bool hasTraffic = !string.IsNullOrEmpty(city.CountryIso2) && _countryMetrics.TryGetValue(city.CountryIso2, out cm) &&
                                              (cm.AllowedCount > 0 || cm.LoggedCount > 0 || cm.BlockedCount > 0 || cm.TotalCallouts > 0);
                            int prio = (inSelCountry ? 1000 : 0) +
                                       (city.IsCapital ? 400 : 0) +
                                       (hasTraffic ? 140 : 0) -
                                       (city.ScaleRank * 18);
                            ProjectedCityCandidate cand = new ProjectedCityCandidate
                            {
                                City = city,
                                ScreenX = csx,
                                ScreenY = csy,
                                DepthRz = crz,
                                PriorityScore = prio
                            };
                            visibleCities.Add(cand);
                            _hitCities.Add(cand);
                        }
                    }
                }

                // 4. Great-Circle 3D Flight Arcs (from REAL Host Computer Origin — NEVER hardcoded Washington, DC!) & Connection Pins
                double origVx = 0.0, origVy = 0.0, origVz = 0.0;
                double origSx = 0.0, origSy = 0.0, origRz = -1.0;
                if (_hasHostOrigin)
                {
                    LonLatToUnitSphere(_hostOriginLon, _hostOriginLat, out origVx, out origVy, out origVz);
                    ProjectUnitVector(origVx, origVy, origVz, sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out origSx, out origSy, out origRz);
                }

                List<Rect> placedTagRects = new List<Rect>();
                if (lonLatReservedRects != null && lonLatReservedRects.Count > 0)
                {
                    for (int li = 0; li < lonLatReservedRects.Count; li++)
                    {
                        placedTagRects.Add(lonLatReservedRects[li]);
                    }
                }
                int maxLabels = _isFullPageExpanded ? 24 : (_isDashboardMode ? 12 : 18);
                int drawnLabels = 0;
                _lastRenderedPinLabels.Clear();

                if (_hasHostOrigin && origRz >= 0.0 && origSx >= -12.0 && origSx <= w + 12.0 && origSy >= -12.0 && origSy <= h + 12.0)
                {
                    dc.DrawEllipse(StaticHostOriginHalo, null, new Point(origSx, origSy), 9.5, 9.5);
                    dc.DrawEllipse(StaticHostOriginFill, StaticHostOriginPen, new Point(origSx, origSy), 4.8, 4.8);
                    if (!_isDragging)
                    {
                        string hostTag = !string.IsNullOrEmpty(_hostOriginLabel)
                            ? ("THIS PC · " + _hostOriginLabel)
                            : "THIS PC";
                        if (hostTag.Length > 34) hostTag = hostTag.Substring(0, 33) + "…";
#pragma warning disable 0618
                        FormattedText hft = new FormattedText(
                            hostTag,
                            CultureInfo.InvariantCulture,
                            FlowDirection.LeftToRight,
                            StaticMonoBoldTf,
                            9.1,
                            WidgetTheme.BrushCyan);
#pragma warning restore 0618
                        double hbx = origSx + 7.0;
                        double hby = origSy - (hft.Height * 0.5);
                        Rect hCand = new Rect(hbx - 3.0, hby - 1.5, hft.Width + 6.0, hft.Height + 3.0);
                        if (hCand.Right < w - 6 && hCand.Top > 6 && hCand.Bottom < h - 26)
                        {
                            placedTagRects.Add(hCand);
                            dc.DrawRoundedRectangle(StaticTagBg, StaticTagCyanPen, hCand, 3.0, 3.0);
                            dc.DrawText(hft, new Point(hbx, hby));
                        }
                    }
                }

                for (int i = 0; i < _connections.Count; i++)
                {
                    GlobeConnectionPoint cp = _connections[i];
                    if (cp == null) continue;
                    double tvx, tvy, tvz;
                    LonLatToUnitSphere(cp.Longitude, cp.Latitude, out tvx, out tvy, out tvz);

                    double tsx, tsy, trz;
                    ProjectUnitVector(tvx, tvy, tvz, sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out tsx, out tsy, out trz);

                    bool isSelConn = (_selectedConnection != null && string.Equals(_selectedConnection.Id, cp.Id, StringComparison.Ordinal));
                    Brush accent = cp.IsBlocked
                        ? WidgetTheme.BrushCrimsonBright
                        : (cp.IsLogged ? WidgetTheme.BrushAmberBright : WidgetTheme.BrushEmerald);

                    // Great-circle elevated 3D arc from true host computer origin to destination (even when one endpoint is rotated past horizon)
                    if (_hasHostOrigin && (trz >= -0.25 || origRz >= -0.25))
                    {
                        double dot = origVx * tvx + origVy * tvy + origVz * tvz;
                        if (dot < 0.999985) // > ~0.31 deg physical separation so same-city loopback/ISP pin doesn't self-arc, while all cross-state & international flows draw cleanly!
                        {
                            StreamGeometry arcGeo = BuildGreatCircleArcGeometry(
                                origVx, origVy, origVz, tvx, tvy, tvz,
                                sinLon, cosLon, sinLat, cosLat, cx, cy, radius);
                            if (arcGeo != null)
                            {
                                Pen arcPen = cp.IsBlocked
                                    ? (isSelConn ? StaticArcBlockSelPen : StaticArcBlockPen)
                                    : (cp.IsLogged
                                        ? (isSelConn ? StaticArcLogSelPen : StaticArcLogPen)
                                        : (isSelConn ? StaticArcAllowSelPen : StaticArcAllowPen));
                                dc.DrawGeometry(null, arcPen, arcGeo);
                            }
                        }
                    }

                    if (trz < 0.0) continue; // Pin itself is on back hemisphere of 3D globe
                    if (tsx < -20.0 || tsx > w + 20.0 || tsy < -20.0 || tsy > h + 20.0) continue;

                    double pinRad = isSelConn ? 7.5 : 4.2;
                    Brush haloBr = cp.IsBlocked
                        ? (isSelConn ? StaticBlockHaloSel : StaticBlockHalo)
                        : (cp.IsLogged
                            ? (isSelConn ? StaticLogHaloSel : StaticLogHalo)
                            : (isSelConn ? StaticAllowHaloSel : StaticAllowHalo));
                    dc.DrawEllipse(haloBr, null, new Point(tsx, tsy), isSelConn ? 14.0 : 8.0, isSelConn ? 14.0 : 8.0);
                    dc.DrawEllipse(isSelConn ? WidgetTheme.BrushSoftWhite : accent, isSelConn ? StaticPinSelectedPen : StaticPinNormalPen, new Point(tsx, tsy), pinRad, pinRad);

                    Rect badgeRect = new Rect(tsx - 10, tsy - 10, 20, 20);
                    if (!_isDragging && (drawnLabels < maxLabels || isSelConn))
                    {
                        DomainInfrastructureProfile pinInfra = (!string.IsNullOrEmpty(cp.Domain) && cp.Domain != "—") || !string.IsNullOrEmpty(cp.RemoteIp)
                            ? DomainInfrastructureResolver.GetFastOrQueueAsync(cp.Domain != "—" ? cp.Domain : "", cp.RemoteIp)
                            : null;
                        string shortLbl = cp.FormatCompactMapPinLabel(pinInfra);
                        if (shortLbl.Length > 40) shortLbl = shortLbl.Substring(0, 39) + "…";
#pragma warning disable 0618
                        FormattedText ft = new FormattedText(
                            shortLbl,
                            CultureInfo.InvariantCulture,
                            FlowDirection.LeftToRight,
                            StaticMonoBoldTf,
                            isSelConn ? 10.2 : 8.9,
                            isSelConn ? WidgetTheme.BrushCyan : WidgetTheme.BrushSoftWhite);
#pragma warning restore 0618
                        double bx = tsx + pinRad + 5.0;
                        double by = tsy - (ft.Height * 0.5);
                        Rect cand = new Rect(bx - 3, by - 1.5, ft.Width + 6, ft.Height + 3);
                        bool collides = false;
                        if (!isSelConn)
                        {
                            for (int p = 0; p < placedTagRects.Count; p++)
                            {
                                if (placedTagRects[p].IntersectsWith(cand)) { collides = true; break; }
                            }
                        }
                        if (!collides && cand.Right < w - 6 && cand.Top > 6 && cand.Bottom < h - 26)
                        {
                            placedTagRects.Add(cand);
                            drawnLabels++;
                            _lastRenderedPinLabels.Add(shortLbl);
                            Pen tagPen = isSelConn
                                ? StaticTagCyanPen
                                : (cp.IsBlocked ? StaticTagBlockPen : (cp.IsLogged ? StaticTagLogPen : StaticTagAllowPen));
                            dc.DrawRoundedRectangle(StaticTagBg, tagPen, cand, 3.0, 3.0);
                            dc.DrawText(ft, new Point(bx, by));
                            badgeRect = Rect.Union(badgeRect, cand);
                        }
                    }

                    _hitPins.Add(new ProjectedPinHit
                    {
                        Connection = cp,
                        ScreenPt = new Point(tsx, tsy),
                        BadgeRect = badgeRect
                    });

                    if (isSelConn)
                    {
                        _selectedConnectionAnchorScreenPt = new Point(tsx, tsy);
                    }
                }

                // 4b. Non-Overlapping National Capital (★), City, & State/Province Labels (collision-checked against connection badges!)
                if (!_isDragging)
                {
                    Typeface geoUiTf = StaticGeoUiTf;
                    Typeface stateTf = StaticStateTf;
                    Brush capTextBr = StaticCapTextBr;
                    Brush cityTextBr = StaticCityTextBr;
                    Brush stateTextBr = StaticStateTextBr;
                    Brush geoPillBg = StaticGeoPillBg;

                    // Reserve small keep-out pads around connection pins so city labels never sit over pins
                    for (int pi = 0; pi < _hitPins.Count; pi++)
                    {
                        Point pPt = _hitPins[pi].ScreenPt;
                        placedTagRects.Add(new Rect(pPt.X - 9, pPt.Y - 9, 18, 18));
                    }

                    if (visibleCities.Count > 1)
                    {
                        visibleCities.Sort(delegate(ProjectedCityCandidate a, ProjectedCityCandidate b)
                        {
                            int cmp = b.PriorityScore.CompareTo(a.PriorityScore);
                            return cmp != 0 ? cmp : b.DepthRz.CompareTo(a.DepthRz);
                        });
                    }

                    int maxCityCapLabels = _isFullPageExpanded
                        ? (int)Math.Min(72, 26 + (_zoomFactor * 12))
                        : (int)Math.Min(48, (_isDashboardMode ? 16 : 22) + (_zoomFactor * 9));
                    int drawnGeoLabels = 0;

                    for (int ci = 0; ci < visibleCities.Count && drawnGeoLabels < maxCityCapLabels; ci++)
                    {
                        ProjectedCityCandidate cc = visibleCities[ci];
                        if (cc.DepthRz < 0.16) continue;
                        bool inSel = !string.IsNullOrEmpty(_selectedCountryIso2) &&
                                     string.Equals(cc.City.CountryIso2, _selectedCountryIso2, StringComparison.OrdinalIgnoreCase);
                        // At 1.0x unzoomed default, label Capitals + Rank <= 1 world hubs (or cities in selected country); unlock more ranks cleanly on zoom
                        if (!cc.City.IsCapital && !inSel && _zoomFactor < 1.30 && cc.City.ScaleRank > 1) continue;

                        string lblText = cc.City.IsCapital ? ("★ " + cc.City.Name) : cc.City.Name;
                        if (lblText.Length > 22) lblText = lblText.Substring(0, 21) + "…";
                        double fs = cc.City.IsCapital ? (_isFullPageExpanded ? 9.4 : 8.7) : (_isFullPageExpanded ? 8.8 : 8.2);
#pragma warning disable 0618
                        FormattedText ft = new FormattedText(
                            lblText,
                            CultureInfo.InvariantCulture,
                            FlowDirection.LeftToRight,
                            geoUiTf,
                            fs,
                            cc.City.IsCapital ? capTextBr : cityTextBr);
#pragma warning restore 0618
                        double lx = cc.ScreenX + 4.5;
                        double ly = cc.ScreenY - (ft.Height * 0.52);
                        Rect cand = new Rect(lx - 2.0, ly - 1.0, ft.Width + 4.0, ft.Height + 2.0);
                        if (cand.Right > w - 8 || cand.Left < 8 || cand.Top < 26 || cand.Bottom > h - 28) continue;

                        bool collides = false;
                        for (int p = 0; p < placedTagRects.Count; p++)
                        {
                            if (placedTagRects[p].IntersectsWith(cand)) { collides = true; break; }
                        }
                        if (collides) continue;

                        placedTagRects.Add(new Rect(cand.Left - 2.0, cand.Top - 1.5, cand.Width + 4.0, cand.Height + 3.0));
                        dc.DrawRoundedRectangle(geoPillBg, null, cand, 2.5, 2.5);
                        dc.DrawText(ft, new Point(lx, ly));
                        drawnGeoLabels++;
                        _lastRenderedGeoLabelCount++;
                        if (cc.City.IsCapital) _lastRenderedCapitalLabelCount++;
                        else _lastRenderedCityLabelCount++;
                    }

                    // Render State / Province / Prefecture Names where room permits
                    if (stateLabelCandidates != null && stateLabelCandidates.Count > 0)
                    {
                        stateLabelCandidates.Sort(delegate(ProjectedStateLabelCandidate a, ProjectedStateLabelCandidate b)
                        {
                            if (a.IsSelectedCountry != b.IsSelectedCountry) return a.IsSelectedCountry ? -1 : 1;
                            return b.PixelSpan.CompareTo(a.PixelSpan);
                        });
                        int maxStateLabels = _isFullPageExpanded ? 36 : (_isDashboardMode ? 14 : 22);
                        int drawnStates = 0;
                        for (int si = 0; si < stateLabelCandidates.Count && drawnStates < maxStateLabels; si++)
                        {
                            ProjectedStateLabelCandidate sc = stateLabelCandidates[si];
                            string stName = sc.State.Name;
                            if (string.IsNullOrEmpty(stName)) continue;
                            if (stName.Length > 20) stName = stName.Substring(0, 19) + "…";
#pragma warning disable 0618
                            FormattedText sft = new FormattedText(
                                stName,
                                CultureInfo.InvariantCulture,
                                FlowDirection.LeftToRight,
                                stateTf,
                                sc.IsSelectedCountry ? 8.6 : 8.0,
                                stateTextBr);
#pragma warning restore 0618
                            if (sft.Width > sc.PixelSpan * 1.35 && !sc.IsSelectedCountry) continue;
                            double sx = sc.ScreenX - (sft.Width * 0.5);
                            double sy = sc.ScreenY - (sft.Height * 0.5);
                            Rect sCand = new Rect(sx - 2.0, sy - 1.0, sft.Width + 4.0, sft.Height + 2.0);
                            if (sCand.Right > w - 8 || sCand.Left < 8 || sCand.Top < 26 || sCand.Bottom > h - 28) continue;

                            bool sCollides = false;
                            for (int p = 0; p < placedTagRects.Count; p++)
                            {
                                if (placedTagRects[p].IntersectsWith(sCand)) { sCollides = true; break; }
                            }
                            if (sCollides) continue;

                            placedTagRects.Add(new Rect(sCand.Left - 2.0, sCand.Top - 1.5, sCand.Width + 4.0, sCand.Height + 3.0));
                            dc.DrawText(sft, new Point(sx, sy));
                            drawnStates++;
                            _lastRenderedGeoLabelCount++;
                        }
                    }
                }

                // Update anchor screen point if a country callout is currently open
                if (!string.IsNullOrEmpty(_selectedCountryIso2))
                {
                    if (_selectedCountryAnchorVx.HasValue && _selectedCountryAnchorVy.HasValue && _selectedCountryAnchorVz.HasValue)
                    {
                        double lsx, lsy, lrz;
                        ProjectUnitVector(
                            _selectedCountryAnchorVx.Value,
                            _selectedCountryAnchorVy.Value,
                            _selectedCountryAnchorVz.Value,
                            sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out lsx, out lsy, out lrz);
                        _selectedCountryAnchorScreenPt = lrz >= -0.02 ? (Point?)new Point(lsx, lsy) : null;
                    }
                    else if (countries != null)
                    {
                        for (int f = 0; f < countries.Count; f++)
                        {
                            if (string.Equals(countries[f].Iso2, _selectedCountryIso2, StringComparison.OrdinalIgnoreCase))
                            {
                                double lsx, lsy, lrz;
                                ProjectUnitVector(countries[f].LabelVx, countries[f].LabelVy, countries[f].LabelVz,
                                    sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out lsx, out lsy, out lrz);
                                _selectedCountryAnchorScreenPt = lrz >= -0.02 ? (Point?)new Point(lsx, lsy) : null;
                                break;
                            }
                        }
                    }
                }

                // 4c. Pinned Right-Click Approximate GPS Crosshair on 3D Sphere (rotates naturally in 3D lockstep with the globe!)
                if (_hasPinnedGpsMarker)
                {
                    double gvx, gvy, gvz, gsx, gsy, grz;
                    LonLatToUnitSphere(_pinnedGpsLon, _pinnedGpsLat, out gvx, out gvy, out gvz);
                    ProjectUnitVector(gvx, gvy, gvz, sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out gsx, out gsy, out grz);
                    if (grz >= 0.0 && gsx >= -16.0 && gsx <= w + 16.0 && gsy >= -16.0 && gsy <= h + 16.0)
                    {
                        dc.DrawEllipse(StaticGpsReticleHalo, null, new Point(gsx, gsy), 11.5, 11.5);
                        dc.DrawEllipse(null, StaticGpsReticlePen, new Point(gsx, gsy), 6.5, 6.5);
                        dc.DrawLine(StaticGpsReticlePen, new Point(gsx - 10.5, gsy), new Point(gsx - 3.0, gsy));
                        dc.DrawLine(StaticGpsReticlePen, new Point(gsx + 3.0, gsy), new Point(gsx + 10.5, gsy));
                        dc.DrawLine(StaticGpsReticlePen, new Point(gsx, gsy - 10.5), new Point(gsx, gsy - 3.0));
                        dc.DrawLine(StaticGpsReticlePen, new Point(gsx, gsy + 3.0), new Point(gsx, gsy + 10.5));
                        dc.DrawEllipse(WidgetTheme.BrushSoftWhite, null, new Point(gsx, gsy), 1.8, 1.8);
                    }
                }
            }
            finally
            {
                dc.Pop();
            }

            // 5. Compact Bottom-Left Legend Pill
            DrawBottomLegend(dc, w, h);
        }

        private void DrawBottomLegend(DrawingContext dc, double w, double h)
        {
            int allowCnt = 0, logCnt = 0, blockCnt = 0;
            foreach (KeyValuePair<string, GlobeCountryMetric> kv in _countryMetrics)
            {
                if (kv.Value == null) continue;
                if (kv.Value.BlockedCount > 0 || kv.Value.IsBlockedJurisdiction) blockCnt++;
                else if (kv.Value.LoggedCount > 0) logCnt++;
                else if (kv.Value.AllowedCount > 0 || kv.Value.TotalCallouts > 0) allowCnt++;
            }

            string hint = string.Format(CultureInfo.InvariantCulture,
                "Allowed ({0})  ·  Logged ({1})  ·  Blocked ({2})   |   Drag: Rotate 3D Globe  ·  Click: Flag / Details  ·  Double-Click: Full Page  ·  Right-Click: GPS & Actions",
                allowCnt, logCnt, blockCnt);
            Typeface tf = new Typeface(WidgetTheme.FontMono, FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal);
#pragma warning disable 0618
            FormattedText ft = new FormattedText(hint, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, tf, 9.2, WidgetTheme.BrushTextSecondary);
#pragma warning restore 0618
            double maxTextW = Math.Max(80.0, w - 24.0);
            if (ft.Width > maxTextW)
            {
                string compact = string.Format(CultureInfo.InvariantCulture,
                    "Allowed ({0}) · Logged ({1}) · Blocked ({2})  |  Drag: 3D Rotate · Double-Click: Full Page",
                    allowCnt, logCnt, blockCnt);
#pragma warning disable 0618
                ft = new FormattedText(compact, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, tf, 9.1, WidgetTheme.BrushTextSecondary);
#pragma warning restore 0618
            }
            Rect pill = new Rect(8.0, Math.Max(6.0, h - ft.Height - 11.0), Math.Min(w - 16.0, ft.Width + 14.0), ft.Height + 5.0);
            Brush bg = WidgetTheme.FreezeBrush(Color.FromArgb(212, 9, 15, 27));
            Pen bd = new Pen(WidgetTheme.BrushBorder, 1.0);
            bd.Freeze();
            dc.DrawRoundedRectangle(bg, bd, pill, 4.0, 4.0);
            dc.DrawText(ft, new Point(pill.Left + 7.0, pill.Top + 2.5));
        }

        private StreamGeometry BuildGreatCircleArcGeometry(
            double ax, double ay, double az,
            double bx, double by, double bz,
            double sinLon, double cosLon, double sinLat, double cosLat,
            double cx, double cy, double radius)
        {
            StreamGeometry geo = new StreamGeometry();
            bool started = false;
            int drawn = 0;
            using (StreamGeometryContext ctx = geo.Open())
            {
                const int steps = 20;
                for (int s = 0; s <= steps; s++)
                {
                    double t = (double)s / steps;
                    double vx = ax + (bx - ax) * t;
                    double vy = ay + (by - ay) * t;
                    double vz = az + (bz - az) * t;
                    double len = Math.Sqrt(vx * vx + vy * vy + vz * vz);
                    if (len < 1e-6) continue;
                    // Loft slightly above sphere surface in middle of flight arc
                    double loft = 1.0 + (0.065 * Math.Sin(Math.PI * t));
                    vx = (vx / len) * loft;
                    vy = (vy / len) * loft;
                    vz = (vz / len) * loft;

                    double sx, sy, rz;
                    ProjectUnitVector(vx, vy, vz, sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out sx, out sy, out rz);
                    if (rz >= -0.02)
                    {
                        if (!started)
                        {
                            ctx.BeginFigure(new Point(sx, sy), false, false);
                            started = true;
                        }
                        else
                        {
                            ctx.LineTo(new Point(sx, sy), true, false);
                            drawn++;
                        }
                    }
                    else
                    {
                        started = false;
                    }
                }
            }
            if (drawn == 0) return null;
            geo.Freeze();
            return geo;
        }

        private void RenderLongitudeLatitudeOverlay(
            DrawingContext dc,
            double w,
            double h,
            double cx,
            double cy,
            double radius,
            double sinLon,
            double cosLon,
            double sinLat,
            double cosLat,
            List<Rect> outLabelRects)
        {
            int stepDeg = _zoomFactor >= 2.3 ? 15 : 30;
            StreamGeometry gratGeo = new StreamGeometry();
            StreamGeometry eqGeo = new StreamGeometry();
            int drawnLines = 0;

            using (StreamGeometryContext gCtx = gratGeo.Open())
            {
                for (int lon = -180 + stepDeg; lon < 180; lon += stepDeg)
                {
                    if (lon == 0) continue;
                    if (AppendGraticuleMeridian(gCtx, lon, sinLon, cosLon, sinLat, cosLat, cx, cy, radius))
                    {
                        drawnLines++;
                    }
                }
                for (int lat = -75; lat <= 75; lat += 15)
                {
                    if (lat == 0 || (lat % stepDeg) != 0) continue;
                    if (AppendGraticuleParallel(gCtx, lat, sinLon, cosLon, sinLat, cosLat, cx, cy, radius))
                    {
                        drawnLines++;
                    }
                }
            }
            gratGeo.Freeze();
            if (drawnLines > 0)
            {
                dc.DrawGeometry(null, StaticGratOverlayPen, gratGeo);
            }

            int refLines = 0;
            using (StreamGeometryContext eCtx = eqGeo.Open())
            {
                if (AppendGraticuleMeridian(eCtx, 0, sinLon, cosLon, sinLat, cosLat, cx, cy, radius)) refLines++;
                if (AppendGraticuleMeridian(eCtx, 180, sinLon, cosLon, sinLat, cosLat, cx, cy, radius)) refLines++;
                if (AppendGraticuleParallel(eCtx, 0, sinLon, cosLon, sinLat, cosLat, cx, cy, radius)) refLines++;
            }
            eqGeo.Freeze();
            if (refLines > 0)
            {
                dc.DrawGeometry(null, StaticEqOverlayPen, eqGeo);
            }
            _lastRenderedLonLatLineCount = drawnLines + refLines;

            if (_isDragging) return;

            // Render crisp, real-world-accurate Latitude & Longitude degree badges on the visible front hemisphere
            double latAnchorLon = NormalizeLongitude(_centerLonDeg - 18.0);
            for (int lat = -75; lat <= 75; lat += 15)
            {
                if ((lat % stepDeg) != 0 && lat != 0) continue;
                double vx, vy, vz, sx, sy, rz;
                LonLatToUnitSphere(latAnchorLon, lat, out vx, out vy, out vz);
                ProjectUnitVector(vx, vy, vz, sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out sx, out sy, out rz);
                if (rz < 0.20)
                {
                    LonLatToUnitSphere(_centerLonDeg, lat, out vx, out vy, out vz);
                    ProjectUnitVector(vx, vy, vz, sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out sx, out sy, out rz);
                }
                if (rz < 0.18) continue;

                string latLbl = lat == 0
                    ? "0° EQ"
                    : (lat > 0
                        ? (lat.ToString(CultureInfo.InvariantCulture) + "°N")
                        : ((-lat).ToString(CultureInfo.InvariantCulture) + "°S"));
                TryDrawLonLatDegreePill(dc, latLbl, lat == 0, sx, sy, w, h, outLabelRects);
            }

            double lonAnchorLat = WidgetTheme.ClampSafe(_centerLatDeg * 0.35, -45.0, 45.0);
            if (Math.Abs(lonAnchorLat) < 8.5)
            {
                lonAnchorLat = _centerLatDeg >= 0.0 ? 8.5 : -8.5;
            }
            for (int lon = -180 + stepDeg; lon <= 180; lon += stepDeg)
            {
                double vx, vy, vz, sx, sy, rz;
                LonLatToUnitSphere(lon, lonAnchorLat, out vx, out vy, out vz);
                ProjectUnitVector(vx, vy, vz, sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out sx, out sy, out rz);
                if (rz < 0.18) continue;

                string lonLbl;
                if (lon == 0) lonLbl = "0° PM";
                else if (lon == 180 || lon == -180) lonLbl = "180°";
                else if (lon > 0) lonLbl = lon.ToString(CultureInfo.InvariantCulture) + "°E";
                else lonLbl = (-lon).ToString(CultureInfo.InvariantCulture) + "°W";

                TryDrawLonLatDegreePill(dc, lonLbl, lon == 0 || lon == 180, sx, sy, w, h, outLabelRects);
            }
        }

        private void TryDrawLonLatDegreePill(
            DrawingContext dc,
            string label,
            bool isReferenceAxis,
            double sx,
            double sy,
            double w,
            double h,
            List<Rect> outLabelRects)
        {
#pragma warning disable 0618
            FormattedText ft = new FormattedText(
                label,
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                StaticMonoBoldTf,
                isReferenceAxis ? 8.6 : 8.0,
                isReferenceAxis ? StaticEqTextBr : StaticLonLatTextBr);
#pragma warning restore 0618
            double lx = sx - (ft.Width * 0.5);
            double ly = sy - (ft.Height * 0.5);
            Rect pill = new Rect(lx - 2.5, ly - 1.0, ft.Width + 5.0, ft.Height + 2.0);
            if (pill.Left < 10.0 || pill.Right > w - 10.0 || pill.Top < 32.0 || pill.Bottom > h - 30.0)
            {
                return;
            }
            if (outLabelRects != null)
            {
                for (int i = 0; i < outLabelRects.Count; i++)
                {
                    if (outLabelRects[i].IntersectsWith(pill)) return;
                }
                outLabelRects.Add(new Rect(pill.Left - 3.0, pill.Top - 2.0, pill.Width + 6.0, pill.Height + 4.0));
            }
            dc.DrawRoundedRectangle(StaticLonLatPillBg, isReferenceAxis ? StaticLonLatPillPen : null, pill, 2.5, 2.5);
            dc.DrawText(ft, new Point(lx, ly));
            _lastRenderedLonLatLabelCount++;
        }

        private bool AppendGraticuleMeridian(
            StreamGeometryContext ctx, int lonDeg,
            double sinLon, double cosLon, double sinLat, double cosLat,
            double cx, double cy, double radius)
        {
            bool open = false;
            bool drewAny = false;
            double prevSx = 0.0, prevSy = 0.0, prevRz = -1.0;
            bool hasPrev = false;
            for (int lat = -87; lat <= 87; lat += 3)
            {
                double vx, vy, vz, sx, sy, rz;
                LonLatToUnitSphere(lonDeg, lat, out vx, out vy, out vz);
                ProjectUnitVector(vx, vy, vz, sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out sx, out sy, out rz);
                if (rz >= 0.0)
                {
                    if (!open)
                    {
                        if (hasPrev && prevRz < 0.0)
                        {
                            Point enterPt = InterpolateHorizonCrossing(prevSx, prevSy, prevRz, sx, sy, rz, cx, cy, radius);
                            ctx.BeginFigure(enterPt, false, false);
                            ctx.LineTo(new Point(sx, sy), true, false);
                        }
                        else
                        {
                            ctx.BeginFigure(new Point(sx, sy), false, false);
                        }
                        open = true;
                    }
                    else
                    {
                        ctx.LineTo(new Point(sx, sy), true, false);
                    }
                    drewAny = true;
                }
                else
                {
                    if (open && hasPrev && prevRz >= 0.0)
                    {
                        Point exitPt = InterpolateHorizonCrossing(prevSx, prevSy, prevRz, sx, sy, rz, cx, cy, radius);
                        ctx.LineTo(exitPt, true, false);
                    }
                    open = false;
                }
                prevSx = sx;
                prevSy = sy;
                prevRz = rz;
                hasPrev = true;
            }
            return drewAny;
        }

        private bool AppendGraticuleParallel(
            StreamGeometryContext ctx, int latDeg,
            double sinLon, double cosLon, double sinLat, double cosLat,
            double cx, double cy, double radius)
        {
            bool open = false;
            bool drewAny = false;
            double prevSx = 0.0, prevSy = 0.0, prevRz = -1.0;
            bool hasPrev = false;
            for (int lon = -180; lon <= 180; lon += 3)
            {
                double vx, vy, vz, sx, sy, rz;
                LonLatToUnitSphere(lon, latDeg, out vx, out vy, out vz);
                ProjectUnitVector(vx, vy, vz, sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out sx, out sy, out rz);
                if (rz >= 0.0)
                {
                    if (!open)
                    {
                        if (hasPrev && prevRz < 0.0)
                        {
                            Point enterPt = InterpolateHorizonCrossing(prevSx, prevSy, prevRz, sx, sy, rz, cx, cy, radius);
                            ctx.BeginFigure(enterPt, false, false);
                            ctx.LineTo(new Point(sx, sy), true, false);
                        }
                        else
                        {
                            ctx.BeginFigure(new Point(sx, sy), false, false);
                        }
                        open = true;
                    }
                    else
                    {
                        ctx.LineTo(new Point(sx, sy), true, false);
                    }
                    drewAny = true;
                }
                else
                {
                    if (open && hasPrev && prevRz >= 0.0)
                    {
                        Point exitPt = InterpolateHorizonCrossing(prevSx, prevSy, prevRz, sx, sy, rz, cx, cy, radius);
                        ctx.LineTo(exitPt, true, false);
                    }
                    open = false;
                }
                prevSx = sx;
                prevSy = sy;
                prevRz = rz;
                hasPrev = true;
            }
            return drewAny;
        }

        private static double ComputeLog01(double val, double maxVal)
        {
            if (val <= 0 || maxVal <= 0) return 0.0;
            double n = Math.Log10(1.0 + val) / Math.Log10(1.0 + Math.Max(1.0, maxVal));
            return n < 0.0 ? 0.0 : (n > 1.0 ? 1.0 : n);
        }

        private static void EvaluateThermalColors(double t01, bool blocked, out Brush fill, out Brush stroke)
        {
            if (blocked)
            {
                byte r = (byte)(155 + (int)(t01 * 95));
                fill = WidgetTheme.FreezeBrush(Color.FromArgb((byte)(145 + (int)(t01 * 70)), r, 34, 48));
                stroke = WidgetTheme.BrushCrimsonBright;
                return;
            }
            if (t01 < 0.45)
            {
                double k = t01 / 0.45;
                fill = WidgetTheme.FreezeBrush(Color.FromArgb(165, (byte)(14 + k * 20), (byte)(110 + k * 75), (byte)(150 - k * 25)));
                stroke = WidgetTheme.BrushEmerald;
            }
            else
            {
                double k = (t01 - 0.45) / 0.55;
                fill = WidgetTheme.FreezeBrush(Color.FromArgb(185, (byte)(40 + k * 205), (byte)(180 - k * 45), (byte)(95 - k * 75)));
                stroke = k > 0.5 ? WidgetTheme.BrushAmberBright : WidgetTheme.BrushCyan;
            }
        }

        // ============================================================================================
        // MOUSE INTERACTIONS: 3D DRAG-ROTATE, DOUBLE-CLICK FULL PAGE, SINGLE-CLICK POPUPS, RIGHT-CLICK
        // ============================================================================================

        private void OnGlobeMouseWheel(object sender, MouseWheelEventArgs e)
        {
            e.Handled = true;
            SetZoom(e.Delta > 0 ? (_zoomFactor * 1.18) : (_zoomFactor / 1.18));
        }

        private void OnGlobeMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
        {
            if (ForensicContextMenuBuilder.IsInteractiveButtonOrColumnHeader(e.OriginalSource as DependencyObject))
            {
                return;
            }
            if (IsInsidePopupCard(e.OriginalSource as DependencyObject))
            {
                return;
            }

            if (e.ClickCount >= 2)
            {
                e.Handled = true;
                _isDragging = false;
                _dragMoved = false;
                _suppressMouseUpAfterDoubleClick = true;
                // Capture mouse BEFORE toggling full-page bounds so the matching MouseLeftButtonUp of this
                // double-click stays owned by the globe and never leaks onto newly revealed cards underneath!
                try { CaptureMouse(); } catch { }
                if (OnToggleFullPageRequested != null)
                {
                    OnToggleFullPageRequested();
                }
                return;
            }

            _suppressMouseUpAfterDoubleClick = false;
            _isDragging = true;
            _dragMoved = false;
            _dragStartPt = e.GetPosition(this);
            _dragStartLon = _centerLonDeg;
            _dragStartLat = _centerLatDeg;
            CaptureMouse();
            e.Handled = true;
        }

        private void OnGlobeMouseMove(object sender, MouseEventArgs e)
        {
            if (!_isDragging) return;
            if (e.LeftButton != MouseButtonState.Pressed)
            {
                _isDragging = false;
                ReleaseMouseCapture();
                _renderSurface.InvalidateVisual();
                return;
            }

            Point cur = e.GetPosition(this);
            double dx = cur.X - _dragStartPt.X;
            double dy = cur.Y - _dragStartPt.Y;
            if (!_dragMoved && Math.Abs(dx) < 3.5 && Math.Abs(dy) < 3.5)
            {
                return;
            }

            _dragMoved = true;
            double sens = 0.34 / Math.Sqrt(Math.Max(1.0, _zoomFactor));
            _centerLonDeg = NormalizeLongitude(_dragStartLon - (dx * sens));
            _centerLatDeg = WidgetTheme.ClampSafe(_dragStartLat + (dy * sens), -80.0, 80.0);

            int nowTick = Environment.TickCount;
            if (unchecked(nowTick - _lastDragRedrawTick) < 16)
            {
                return; // Coalesce 500-1000 Hz mouse-move streams to smooth 60 FPS so WPF render queue never saturates!
            }
            _lastDragRedrawTick = nowTick;
            UpdateReadoutText();
            _renderSurface.InvalidateVisual();
            if (_popupLayer.Children.Count > 0)
            {
                RebuildActivePopupOverlay();
            }
        }

        private void OnGlobeMouseLeftButtonUp(object sender, MouseButtonEventArgs e)
        {
            if (_suppressMouseUpAfterDoubleClick)
            {
                _suppressMouseUpAfterDoubleClick = false;
                if (IsMouseCaptured)
                {
                    try { ReleaseMouseCapture(); } catch { }
                }
                e.Handled = true;
                return;
            }
            if (IsInsidePopupCard(e.OriginalSource as DependencyObject) ||
                ForensicContextMenuBuilder.IsInteractiveButtonOrColumnHeader(e.OriginalSource as DependencyObject))
            {
                return;
            }

            bool wasDrag = _dragMoved;
            _isDragging = false;
            _dragMoved = false;
            if (IsMouseCaptured) ReleaseMouseCapture();

            if (wasDrag)
            {
                // Full-resolution redraw on mouse-up after smooth LOD drag
                _renderSurface.InvalidateVisual();
                RebuildActivePopupOverlay();
                e.Handled = true;
                return;
            }

            Point clickPt = e.GetPosition(this);
            e.Handled = true;

            // 1. Priority Hit-Test: Single-click on any Connection Pin / Domain / IP -> enlarge & show full forensic details!
            ProjectedPinHit hitPin = HitTestConnectionPin(clickPt);
            if (hitPin != null && hitPin.Connection != null)
            {
                _selectedConnection = hitPin.Connection;
                _selectedConnectionAnchorScreenPt = hitPin.ScreenPt;
                _selectedCountryIso2 = hitPin.Connection.CountryCode ?? "";
                _selectedCountryAnchorScreenPt = null;
                _renderSurface.InvalidateVisual();
                RebuildActivePopupOverlay();
                if (OnConnectionSelected != null) OnConnectionSelected(hitPin.Connection);
                return;
            }

            // 1b. City / National Capital Marker Hit-Test: Single-click on a Capital (★) or City (•) -> show Country Flag + Capital/State/City Callout!
            ProjectedCityCandidate hitCity = HitTestCityMarker(clickPt);
            if (hitCity != null && hitCity.City != null && !string.IsNullOrEmpty(hitCity.City.CountryIso2))
            {
                _selectedConnection = null;
                _selectedConnectionAnchorScreenPt = null;
                _selectedCountryIso2 = hitCity.City.CountryIso2;
                _selectedSubRegionDetail = (hitCity.City.IsCapital ? ("Capital: ★ " + hitCity.City.Name) : ("City: " + hitCity.City.Name)) +
                    (!string.IsNullOrEmpty(hitCity.City.Admin1Name) && !string.Equals(hitCity.City.Admin1Name, hitCity.City.Name, StringComparison.OrdinalIgnoreCase)
                        ? (" · " + hitCity.City.Admin1Name)
                        : "");
                _selectedCountryAnchorScreenPt = new Point(hitCity.ScreenX, hitCity.ScreenY);
                _selectedCountryAnchorVx = hitCity.City.Vx;
                _selectedCountryAnchorVy = hitCity.City.Vy;
                _selectedCountryAnchorVz = hitCity.City.Vz;
                _renderSurface.InvalidateVisual();
                RebuildActivePopupOverlay();

                GlobeCountryMetric cm;
                _countryMetrics.TryGetValue(hitCity.City.CountryIso2, out cm);
                if (OnCountrySelected != null) OnCountrySelected(hitCity.City.CountryIso2, cm);
                return;
            }

            // 2. Country Polygon Hit-Test: Single-click on any Country (when Countries borders are ON) -> show small Country Name + Flag + State/Capital Callout Box with Arrow!
            ProjectedCountryPoly hitCountry = _showCountries ? HitTestCountryPolygon(clickPt) : null;
            if (hitCountry != null)
            {
                _selectedConnection = null;
                _selectedConnectionAnchorScreenPt = null;
                _selectedCountryIso2 = hitCountry.Iso2;
                _selectedCountryAnchorScreenPt = clickPt;
                StoreUnitVectorFromScreenPoint(clickPt, hitCountry.Iso2);
                _selectedSubRegionDetail = ResolveNearestAdmin1StateName(hitCountry.Iso2);
                _renderSurface.InvalidateVisual();
                RebuildActivePopupOverlay();

                GlobeCountryMetric m;
                _countryMetrics.TryGetValue(hitCountry.Iso2, out m);
                if (OnCountrySelected != null) OnCountrySelected(hitCountry.Iso2, m);
                return;
            }

            // 3. Clicked empty ocean -> clear popup cleanly
            _selectedConnection = null;
            _selectedConnectionAnchorScreenPt = null;
            _selectedCountryIso2 = "";
            _selectedSubRegionDetail = "";
            _selectedCountryAnchorScreenPt = null;
            _selectedCountryAnchorVx = null;
            _selectedCountryAnchorVy = null;
            _selectedCountryAnchorVz = null;
            _hasPinnedGpsMarker = false;
            _pinnedGpsContextLabel = "";
            _renderSurface.InvalidateVisual();
            _popupLayer.Children.Clear();
        }

        public bool TryProjectLonLatToScreenPoint(double latDeg, double lonDeg, double viewportW, double viewportH, out Point screenPt)
        {
            double w = viewportW >= 60.0 ? viewportW : (ActualWidth >= 60.0 ? ActualWidth : (Width >= 60.0 ? Width : 640.0));
            double h = viewportH >= 60.0 ? viewportH : (ActualHeight >= 60.0 ? ActualHeight : (Height >= 60.0 ? Height : 380.0));
            double baseRadius = Math.Max(42.0, (Math.Min(w, h - 18.0) * 0.46));
            double radius = baseRadius * _zoomFactor;
            double cx = w * 0.5;
            double cy = (h - 10.0) * 0.5;
            double lam0 = _centerLonDeg * (Math.PI / 180.0);
            double phi0 = _centerLatDeg * (Math.PI / 180.0);
            double vx, vy, vz, sx, sy, rz;
            LonLatToUnitSphere(lonDeg, latDeg, out vx, out vy, out vz);
            ProjectUnitVector(vx, vy, vz, Math.Sin(lam0), Math.Cos(lam0), Math.Sin(phi0), Math.Cos(phi0), cx, cy, radius, out sx, out sy, out rz);
            screenPt = new Point(sx, sy);
            return rz >= 0.0;
        }

        public bool TryResolveGpsCoordinatesFromScreenPoint(Point screenPt, out double latDeg, out double lonDeg)
        {
            double w = ActualWidth >= 60.0 ? ActualWidth : (Width >= 60.0 ? Width : 640.0);
            double h = ActualHeight >= 60.0 ? ActualHeight : (Height >= 60.0 ? Height : 380.0);
            return TryResolveGpsCoordinatesFromScreenPoint(screenPt, w, h, out latDeg, out lonDeg);
        }

        public bool TryResolveGpsCoordinatesFromScreenPoint(Point screenPt, double viewportW, double viewportH, out double latDeg, out double lonDeg)
        {
            latDeg = 0.0;
            lonDeg = 0.0;
            if (double.IsNaN(screenPt.X) || double.IsNaN(screenPt.Y) || double.IsInfinity(screenPt.X) || double.IsInfinity(screenPt.Y))
            {
                return false;
            }
            double w = viewportW >= 60.0 ? viewportW : 640.0;
            double h = viewportH >= 60.0 ? viewportH : 380.0;
            double baseRadius = Math.Max(42.0, (Math.Min(w, h - 18.0) * 0.46));
            double radius = baseRadius * _zoomFactor;
            if (radius <= 1.0) return false;

            double cx = w * 0.5;
            double cy = (h - 10.0) * 0.5;
            double x1 = (screenPt.X - cx) / radius;
            double y2 = (cy - screenPt.Y) / radius;
            double r2 = (x1 * x1) + (y2 * y2);
            if (r2 > 1.000001)
            {
                // Outside Earth's 3D spherical disc (outer space background) — never synthesize fake coordinates!
                return false;
            }

            double rz = Math.Sqrt(Math.Max(0.0, 1.0 - r2));
            double lam0 = _centerLonDeg * (Math.PI / 180.0);
            double phi0 = _centerLatDeg * (Math.PI / 180.0);
            double sinLon = Math.Sin(lam0);
            double cosLon = Math.Cos(lam0);
            double sinLat = Math.Sin(phi0);
            double cosLat = Math.Cos(phi0);

            // Exact orthogonal inverse of ProjectUnitVector + LonLatToUnitSphere
            double y1 = (y2 * cosLat) + (rz * sinLat);
            double z1 = (-y2 * sinLat) + (rz * cosLat);
            double vx = (x1 * cosLon) + (z1 * sinLon);
            double vy = y1;
            double vz = (-x1 * sinLon) + (z1 * cosLon);

            latDeg = Math.Asin(WidgetTheme.ClampSafe(vy, -1.0, 1.0)) * (180.0 / Math.PI);
            lonDeg = NormalizeLongitude(Math.Atan2(vx, vz) * (180.0 / Math.PI));
            return true;
        }

        private static string FormatDmsComponent(double absDeg, string hemi)
        {
            int totalSec = (int)Math.Round(Math.Max(0.0, absDeg) * 3600.0);
            int deg = totalSec / 3600;
            int rem = totalSec % 3600;
            int min = rem / 60;
            int sec = rem % 60;
            return string.Format(CultureInfo.InvariantCulture, "{0}°{1:00}'{2:00}\"{3}", deg, min, sec, hemi);
        }

        public static string FormatApproximateGpsShort(double latDeg, double lonDeg)
        {
            string latH = latDeg >= 0.0 ? "N" : "S";
            string lonH = lonDeg >= 0.0 ? "E" : "W";
            return string.Format(
                CultureInfo.InvariantCulture,
                "{0:0.00}° {1}, {2:0.00}° {3}",
                Math.Abs(latDeg),
                latH,
                Math.Abs(lonDeg),
                lonH);
        }

        public static string FormatApproximateGpsDms(double latDeg, double lonDeg)
        {
            return FormatDmsComponent(Math.Abs(latDeg), latDeg >= 0.0 ? "N" : "S") + ", " +
                   FormatDmsComponent(Math.Abs(lonDeg), lonDeg >= 0.0 ? "E" : "W");
        }

        public static string FormatApproximateGpsDisplay(double latDeg, double lonDeg)
        {
            return FormatApproximateGpsShort(latDeg, lonDeg) + "  (" + FormatApproximateGpsDms(latDeg, lonDeg) + ")";
        }

        public static string FormatDecimalGpsPair(double latDeg, double lonDeg)
        {
            return string.Format(CultureInfo.InvariantCulture, "{0:0.0000}, {1:0.0000}", latDeg, lonDeg);
        }

        public void PinApproximateGpsMarker(double latDeg, double lonDeg, string contextLabel)
        {
            _hasPinnedGpsMarker = true;
            _pinnedGpsLat = WidgetTheme.ClampSafe(latDeg, -90.0, 90.0);
            _pinnedGpsLon = NormalizeLongitude(lonDeg);
            _pinnedGpsContextLabel = (contextLabel ?? "").Trim();
            if (_renderSurface != null) _renderSurface.InvalidateVisual();
            if (_popupLayer != null) RebuildActivePopupOverlay();
        }

        public void ClearPinnedGpsMarker()
        {
            if (!_hasPinnedGpsMarker) return;
            _hasPinnedGpsMarker = false;
            _pinnedGpsContextLabel = "";
            if (_renderSurface != null) _renderSurface.InvalidateVisual();
            if (_popupLayer != null) RebuildActivePopupOverlay();
        }

        private void InsertApproximateGpsMenuItems(ContextMenu menu, bool hasGps, double gpsLat, double gpsLon, string contextLabel)
        {
            if (menu == null) return;
            int insertIdx = 0;
            if (menu.Items.Count >= 2)
            {
                MenuItem firstMi = menu.Items[0] as MenuItem;
                if (firstMi != null && (firstMi.Header as string ?? "").IndexOf("GO TO HEATMAP", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    insertIdx = 2;
                }
            }

            if (hasGps)
            {
                string gpsDisplay = FormatApproximateGpsDisplay(gpsLat, gpsLon);
                string gpsShort = FormatApproximateGpsShort(gpsLat, gpsLon);
                string gpsDecimal = FormatDecimalGpsPair(gpsLat, gpsLon);
                string ctxClean = !string.IsNullOrEmpty(contextLabel) ? contextLabel : "World Globe Surface";

                MenuItem pinGpsItem = WidgetTheme.MakeBlueTeamMenuItem(
                    "📍 Approx. GPS: " + gpsDisplay,
                    WidgetTheme.BrushCyan,
                    true,
                    delegate
                    {
                        PinApproximateGpsMarker(gpsLat, gpsLon, ctxClean);
                    });
                pinGpsItem.FontWeight = FontWeights.Bold;

                MenuItem copyGpsItem = WidgetTheme.MakeBlueTeamMenuItem(
                    "📋 Copy GPS Coordinates (" + gpsDecimal + ")",
                    WidgetTheme.BrushEmerald,
                    true,
                    delegate
                    {
                        try { Clipboard.SetText(gpsShort + " (" + gpsDecimal + ")"); } catch { }
                    });

                menu.Items.Insert(insertIdx, WidgetTheme.MakeBlueTeamMenuSeparator());
                if (_hasPinnedGpsMarker)
                {
                    menu.Items.Insert(insertIdx, WidgetTheme.MakeBlueTeamMenuItem(
                        "✕ Clear Pinned GPS Marker",
                        WidgetTheme.BrushTextSecondary,
                        true,
                        delegate { ClearPinnedGpsMarker(); }));
                }
                menu.Items.Insert(insertIdx, copyGpsItem);
                menu.Items.Insert(insertIdx, pinGpsItem);
            }
            else
            {
                MenuItem offSphereItem = WidgetTheme.MakeBlueTeamMenuItem(
                    "📍 Approx. GPS: Outside Earth Sphere (Right-click on Globe)",
                    WidgetTheme.BrushTextMuted,
                    false,
                    null);
                menu.Items.Insert(insertIdx, WidgetTheme.MakeBlueTeamMenuSeparator());
                menu.Items.Insert(insertIdx, offSphereItem);
            }
        }

        public ContextMenu CreateContextMenuAtScreenPointForVerify(Point pt, double viewportW, double viewportH)
        {
            double gpsLat, gpsLon;
            bool hasGps = TryResolveGpsCoordinatesFromScreenPoint(pt, viewportW, viewportH, out gpsLat, out gpsLon);

            ProjectedPinHit pin = HitTestConnectionPin(pt);
            if (pin != null && pin.Connection != null)
            {
                if (!hasGps)
                {
                    gpsLat = pin.Connection.Latitude;
                    gpsLon = pin.Connection.Longitude;
                    hasGps = true;
                }
                ContextMenu cm = BuildConnectionUniversalContextMenu(pin.Connection);
                InsertApproximateGpsMenuItems(cm, hasGps, gpsLat, gpsLon, pin.Connection.PrimaryTargetLabel);
                return cm;
            }

            ProjectedCountryPoly country = HitTestCountryPolygon(pt);
            if (country != null)
            {
                string fullCountry = CountryCatalog.GetCleanFullCountryName(country.Iso2, country.Name);
                ContextMenu cm = BuildCountryUniversalContextMenu(country.Iso2, country.Name);
                InsertApproximateGpsMenuItems(cm, hasGps, gpsLat, gpsLon, fullCountry + " (" + country.Iso2 + ")");
                return cm;
            }

            return BuildStageContextMenu(hasGps, gpsLat, gpsLon);
        }

        private ContextMenu BuildStageContextMenu(bool hasGps, double gpsLat, double gpsLon)
        {
            ContextMenu stageMenu = WidgetTheme.MakeBlueTeamContextMenu();
            if (_isDashboardMode && OnNavigateToWorldHeatmapRequested != null)
            {
                MenuItem goHm = MakeOutlinedGoToHeatmapMenuItem();
                stageMenu.Items.Add(goHm);
                stageMenu.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
            }
            InsertApproximateGpsMenuItems(stageMenu, hasGps, gpsLat, gpsLon, "Maritime / Ocean Surface");
            stageMenu.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                _isFullPageExpanded ? "⤡ Exit Full-Page Globe View" : "⤢ Expand Globe to Full Page",
                WidgetTheme.BrushCyan,
                true,
                delegate { if (OnToggleFullPageRequested != null) OnToggleFullPageRequested(); }));
            stageMenu.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                "↺ Reset 3D Globe Orientation",
                WidgetTheme.BrushTextPrimary,
                true,
                delegate { ResetOrientation(); }));
            return stageMenu;
        }

        private void OnGlobeMouseRightButtonUp(object sender, MouseButtonEventArgs e)
        {
            e.Handled = true;
            Point pt = e.GetPosition(this);
            double gpsLat, gpsLon;
            bool hasGps = TryResolveGpsCoordinatesFromScreenPoint(pt, out gpsLat, out gpsLon);

            ProjectedPinHit pin = HitTestConnectionPin(pt);
            if (pin != null && pin.Connection != null)
            {
                if (!hasGps)
                {
                    gpsLat = pin.Connection.Latitude;
                    gpsLon = pin.Connection.Longitude;
                    hasGps = true;
                }
                _selectedConnection = pin.Connection;
                _selectedConnectionAnchorScreenPt = pin.ScreenPt;
                _renderSurface.InvalidateVisual();
                RebuildActivePopupOverlay();

                ContextMenu cm = BuildConnectionUniversalContextMenu(pin.Connection);
                InsertApproximateGpsMenuItems(cm, hasGps, gpsLat, gpsLon, pin.Connection.PrimaryTargetLabel);
                cm.PlacementTarget = this;
                cm.IsOpen = true;
                return;
            }

            ProjectedCountryPoly country = HitTestCountryPolygon(pt);
            if (country != null)
            {
                string fullCountry = CountryCatalog.GetCleanFullCountryName(country.Iso2, country.Name);
                ContextMenu cm = BuildCountryUniversalContextMenu(country.Iso2, country.Name);
                InsertApproximateGpsMenuItems(cm, hasGps, gpsLat, gpsLon, fullCountry + " (" + country.Iso2 + ")");
                cm.PlacementTarget = this;
                cm.IsOpen = true;
                return;
            }

            // Right-click on ocean / globe stage
            ContextMenu stageMenu = BuildStageContextMenu(hasGps, gpsLat, gpsLon);
            stageMenu.PlacementTarget = this;
            stageMenu.IsOpen = true;
        }

        private MenuItem MakeOutlinedGoToHeatmapMenuItem()
        {
            MenuItem mi = WidgetTheme.MakeBlueTeamMenuItem(
                "🌐 GO TO HEATMAP  (Open Full World Threat Heatmap Page)",
                WidgetTheme.BrushCyan,
                true,
                delegate
                {
                    if (OnNavigateToWorldHeatmapRequested != null) OnNavigateToWorldHeatmapRequested();
                });
            mi.BorderBrush = WidgetTheme.BrushCyan;
            mi.BorderThickness = new Thickness(1.4);
            mi.Background = WidgetTheme.BrushCyanDim;
            mi.FontWeight = FontWeights.Bold;
            mi.Margin = new Thickness(2, 2, 2, 3);
            return mi;
        }

        private ContextMenu BuildConnectionUniversalContextMenu(GlobeConnectionPoint cp)
        {
            DomainInfrastructureProfile ctxInfra = (!string.IsNullOrEmpty(cp.Domain) && cp.Domain != "—") || !string.IsNullOrEmpty(cp.RemoteIp)
                ? DomainInfrastructureResolver.GetFastOrQueueAsync(cp.Domain != "—" ? cp.Domain : "", cp.RemoteIp)
                : null;
            string fullCityState = cp.FormatFullCityState(ctxInfra);
            ForensicContextTarget target = new ForensicContextTarget
            {
                HeaderTitle = cp.PrimaryTargetLabel,
                HeaderSubtitle = string.Format(CultureInfo.InvariantCulture, "{0} · {1} · {2} ({3})",
                    cp.Verdict,
                    !string.IsNullOrEmpty(cp.ProcessName) ? cp.ProcessName : "Socket",
                    !string.IsNullOrEmpty(fullCityState) ? (fullCityState + ", " + cp.CountryCode) : cp.CountryName,
                    cp.CountryCode),
                Pid = cp.Pid,
                ProcessOrServiceName = cp.ProcessName,
                ExecutablePath = cp.ExecutablePath,
                Domain = cp.Domain != "—" ? cp.Domain : "",
                RemoteIp = cp.RemoteIp,
                RemotePort = cp.RemotePort,
                CountryCode = cp.CountryCode,
                FilterToken = !string.IsNullOrEmpty(cp.Domain) && cp.Domain != "—" ? cp.Domain : cp.RemoteIp,
                CurrentSurface = _isDashboardMode ? "dashboard.globe" : "heatmap.globe",
                ModalOwnerWindow = Window.GetWindow(this)
            };

            return ForensicContextMenuBuilder.CreateUniversalMenu(this, target, delegate(ContextMenu m)
            {
                if (_isDashboardMode && OnNavigateToWorldHeatmapRequested != null)
                {
                    m.Items.Insert(0, WidgetTheme.MakeBlueTeamMenuSeparator());
                    m.Items.Insert(0, MakeOutlinedGoToHeatmapMenuItem());
                }
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "🔍 Center & Zoom 3D Globe Here",
                    WidgetTheme.BrushCyan,
                    true,
                    delegate { FocusOnCoordinates(cp.Longitude, cp.Latitude, Math.Max(_zoomFactor, 3.2)); }));
            });
        }

        private ContextMenu BuildCountryUniversalContextMenu(string iso2, string countryName)
        {
            GlobeCountryMetric metric;
            _countryMetrics.TryGetValue(iso2, out metric);
            HeatmapCountryBucket cb = metric != null ? metric.SourceBucket : null;
            HeatmapActorRef topAct = (cb != null && cb.TopActorRefs != null && cb.TopActorRefs.Count > 0) ? cb.TopActorRefs[0] : null;

            ForensicContextTarget target = new ForensicContextTarget
            {
                HeaderTitle = countryName + " (" + iso2 + ")",
                HeaderSubtitle = metric != null
                    ? string.Format(CultureInfo.InvariantCulture, "Allowed: {0} · Logged: {1} · Blocked: {2}", metric.AllowedCount, metric.LoggedCount, metric.BlockedCount)
                    : "0 Observed Connections",
                Pid = topAct != null ? topAct.SamplePid : 0,
                ProcessOrServiceName = topAct != null ? topAct.DisplayName : "",
                ExecutablePath = topAct != null ? topAct.ExecutablePath : "",
                CountryCode = iso2,
                FilterToken = countryName,
                CurrentSurface = _isDashboardMode ? "dashboard.globe" : "heatmap.globe",
                ModalOwnerWindow = Window.GetWindow(this)
            };

            return ForensicContextMenuBuilder.CreateUniversalMenu(this, target, delegate(ContextMenu m)
            {
                if (_isDashboardMode && OnNavigateToWorldHeatmapRequested != null)
                {
                    m.Items.Insert(0, WidgetTheme.MakeBlueTeamMenuSeparator());
                    m.Items.Insert(0, MakeOutlinedGoToHeatmapMenuItem());
                }
            });
        }

        private bool IsInsidePopupCard(DependencyObject src)
        {
            DependencyObject cur = src;
            while (cur != null)
            {
                if (ReferenceEquals(cur, _popupLayer)) return false;
                FrameworkElement fe = cur as FrameworkElement;
                if (fe != null && Equals(fe.Tag, "GlobePopupCard")) return true;
                cur = VisualTreeHelper.GetParent(cur);
            }
            return false;
        }

        private ProjectedCityCandidate HitTestCityMarker(Point pt)
        {
            ProjectedCityCandidate best = null;
            double bestDist = 9.5;
            for (int i = 0; i < _hitCities.Count; i++)
            {
                ProjectedCityCandidate c = _hitCities[i];
                double dx = pt.X - c.ScreenX;
                double dy = pt.Y - c.ScreenY;
                double dist = Math.Sqrt(dx * dx + dy * dy);
                if (dist <= bestDist)
                {
                    bestDist = dist;
                    best = c;
                }
            }
            return best;
        }

        private string ResolveNearestAdmin1StateName(string iso2)
        {
            if (string.IsNullOrEmpty(iso2) || !_selectedCountryAnchorVx.HasValue || _cachedAdmin1ByIso3D == null) return "";
            List<PrecomputedAdmin1Region3D> list;
            if (!_cachedAdmin1ByIso3D.TryGetValue(iso2, out list) || list == null || list.Count == 0) return "";

            double vx = _selectedCountryAnchorVx.Value;
            double vy = _selectedCountryAnchorVy.Value;
            double vz = _selectedCountryAnchorVz.Value;
            PrecomputedAdmin1Region3D best = null;
            double bestDot = -1.0;
            for (int i = 0; i < list.Count; i++)
            {
                PrecomputedAdmin1Region3D r = list[i];
                if (string.IsNullOrEmpty(r.Name)) continue;
                double dot = (vx * r.LabelVx) + (vy * r.LabelVy) + (vz * r.LabelVz);
                if (dot > bestDot)
                {
                    bestDot = dot;
                    best = r;
                }
            }
            return (best != null && bestDot >= 0.965) ? ("State/Region: " + best.Name) : "";
        }

        private string BuildCountrySubNationalSummaryLine(string iso2, string clickedSubDetail)
        {
            string capName = "";
            if (_cachedCapitalNameByIso != null && !string.IsNullOrEmpty(iso2))
            {
                _cachedCapitalNameByIso.TryGetValue(iso2, out capName);
            }
            int stateCnt = 0;
            if (_cachedAdmin1ByIso3D != null && !string.IsNullOrEmpty(iso2))
            {
                List<PrecomputedAdmin1Region3D> sList;
                if (_cachedAdmin1ByIso3D.TryGetValue(iso2, out sList) && sList != null) stateCnt = sList.Count;
            }
            int cityCnt = 0;
            if (_cachedCitiesByIso3D != null && !string.IsNullOrEmpty(iso2))
            {
                List<PrecomputedCity3D> cList;
                if (_cachedCitiesByIso3D.TryGetValue(iso2, out cList) && cList != null) cityCnt = cList.Count;
            }

            List<string> parts = new List<string>(3);
            if (!string.IsNullOrEmpty(clickedSubDetail))
            {
                parts.Add(clickedSubDetail);
            }
            if (!string.IsNullOrEmpty(capName) &&
                _showCapitals &&
                (string.IsNullOrEmpty(clickedSubDetail) || clickedSubDetail.IndexOf(capName, StringComparison.OrdinalIgnoreCase) < 0))
            {
                parts.Add("Capital: ★ " + capName);
            }
            if (string.IsNullOrEmpty(clickedSubDetail) && (stateCnt > 0 || cityCnt > 0))
            {
                if (stateCnt > 0 && cityCnt > 0) parts.Add(stateCnt + " States/Regions · " + cityCnt + " Mapped Cities");
                else if (stateCnt > 0) parts.Add(stateCnt + " States/Regions");
                else parts.Add(cityCnt + " Mapped Cities");
            }
            return parts.Count > 0 ? string.Join("  ·  ", parts.ToArray()) : "";
        }

        private ProjectedPinHit HitTestConnectionPin(Point pt)
        {
            ProjectedPinHit best = null;
            double bestDist = 14.5;
            for (int i = _hitPins.Count - 1; i >= 0; i--)
            {
                ProjectedPinHit p = _hitPins[i];
                double dx = pt.X - p.ScreenPt.X;
                double dy = pt.Y - p.ScreenPt.Y;
                double dist = Math.Sqrt(dx * dx + dy * dy);
                if (dist <= bestDist)
                {
                    bestDist = dist;
                    best = p;
                }
                else if (best == null && p.BadgeRect.Contains(pt))
                {
                    best = p;
                }
            }
            return best;
        }

        private ProjectedCountryPoly HitTestCountryPolygon(Point pt)
        {
            for (int i = _hitCountries.Count - 1; i >= 0; i--)
            {
                ProjectedCountryPoly c = _hitCountries[i];
                if (!c.Bounds.Contains(pt)) continue;
                for (int r = 0; r < c.ScreenRings.Count; r++)
                {
                    if (IsPointInPolygon(c.ScreenRings[r], pt))
                    {
                        return c;
                    }
                }
            }
            return null;
        }

        private static bool IsPointInPolygon(Point[] poly, Point pt)
        {
            if (poly == null || poly.Length < 3) return false;
            bool inside = false;
            for (int i = 0, j = poly.Length - 1; i < poly.Length; j = i++)
            {
                if (((poly[i].Y > pt.Y) != (poly[j].Y > pt.Y)) &&
                    (pt.X < (poly[j].X - poly[i].X) * (pt.Y - poly[i].Y) / ((poly[j].Y - poly[i].Y) + 1e-9) + poly[i].X))
                {
                    inside = !inside;
                }
            }
            return inside;
        }

        // ============================================================================================
        // POPUP OVERLAYS: 1) COUNTRY FLAG + ARROW BOX   2) ENLARGED CONNECTION FORENSIC DETAILS CARD
        // ============================================================================================

        private void StoreUnitVectorFromScreenPoint(Point screenPt, string fallbackIso2)
        {
            double w = ActualWidth >= 60.0 ? ActualWidth : (Width >= 60.0 ? Width : 640.0);
            double h = ActualHeight >= 60.0 ? ActualHeight : (Height >= 60.0 ? Height : 380.0);
            double radius = Math.Max(42.0, (Math.Min(w, h - 18.0) * 0.46)) * _zoomFactor;
            double cx = w * 0.5;
            double cy = (h - 10.0) * 0.5;
            double x1 = (screenPt.X - cx) / radius;
            double y2 = (cy - screenPt.Y) / radius;
            double r2 = (x1 * x1) + (y2 * y2);
            if (r2 <= 1.0)
            {
                double rz = Math.Sqrt(Math.Max(0.0, 1.0 - r2));
                double lam0 = _centerLonDeg * (Math.PI / 180.0);
                double phi0 = _centerLatDeg * (Math.PI / 180.0);
                double sinLon = Math.Sin(lam0), cosLon = Math.Cos(lam0);
                double sinLat = Math.Sin(phi0), cosLat = Math.Cos(phi0);
                double y1 = y2 * cosLat + rz * sinLat;
                double z1 = -y2 * sinLat + rz * cosLat;
                _selectedCountryAnchorVx = x1 * cosLon + z1 * sinLon;
                _selectedCountryAnchorVy = y1;
                _selectedCountryAnchorVz = -x1 * sinLon + z1 * cosLon;
                return;
            }
            if (_cachedCountries3D != null && !string.IsNullOrEmpty(fallbackIso2))
            {
                for (int i = 0; i < _cachedCountries3D.Count; i++)
                {
                    if (string.Equals(_cachedCountries3D[i].Iso2, fallbackIso2, StringComparison.OrdinalIgnoreCase))
                    {
                        _selectedCountryAnchorVx = _cachedCountries3D[i].LabelVx;
                        _selectedCountryAnchorVy = _cachedCountries3D[i].LabelVy;
                        _selectedCountryAnchorVz = _cachedCountries3D[i].LabelVz;
                        return;
                    }
                }
            }
        }

        private void RebuildActivePopupOverlay()
        {
            _popupLayer.Children.Clear();
            double w = ActualWidth >= 60.0 ? ActualWidth : (Width >= 60.0 ? Width : 640.0);
            double h = ActualHeight >= 60.0 ? ActualHeight : (Height >= 60.0 ? Height : 380.0);
            double radius = Math.Max(42.0, (Math.Min(w, h - 18.0) * 0.46)) * _zoomFactor;
            double cx = w * 0.5;
            double cy = (h - 10.0) * 0.5;
            double lam0 = _centerLonDeg * (Math.PI / 180.0);
            double phi0 = _centerLatDeg * (Math.PI / 180.0);
            double sinLon = Math.Sin(lam0), cosLon = Math.Cos(lam0);
            double sinLat = Math.Sin(phi0), cosLat = Math.Cos(phi0);

            if (_selectedConnection != null)
            {
                double tvx, tvy, tvz, tsx, tsy, trz;
                LonLatToUnitSphere(_selectedConnection.Longitude, _selectedConnection.Latitude, out tvx, out tvy, out tvz);
                ProjectUnitVector(tvx, tvy, tvz, sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out tsx, out tsy, out trz);
                if (trz >= -0.02)
                {
                    Point connAnchor = new Point(tsx, tsy);
                    _selectedConnectionAnchorScreenPt = connAnchor;
                    RenderEnlargedConnectionForensicPopup(_selectedConnection, connAnchor, w, h);
                }
                else
                {
                    _selectedConnectionAnchorScreenPt = null;
                }
            }
            else if (!string.IsNullOrEmpty(_selectedCountryIso2) &&
                     (_showCountries || (_showCapitals && !string.IsNullOrEmpty(_selectedSubRegionDetail) && _selectedSubRegionDetail.StartsWith("Capital:", StringComparison.OrdinalIgnoreCase))))
            {
                if (_selectedCountryAnchorVx.HasValue && _selectedCountryAnchorVy.HasValue && _selectedCountryAnchorVz.HasValue)
                {
                    double lsx, lsy, lrz;
                    ProjectUnitVector(
                        _selectedCountryAnchorVx.Value,
                        _selectedCountryAnchorVy.Value,
                        _selectedCountryAnchorVz.Value,
                        sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out lsx, out lsy, out lrz);
                    _selectedCountryAnchorScreenPt = lrz >= -0.02 ? (Point?)new Point(lsx, lsy) : null;
                }
                if (_selectedCountryAnchorScreenPt.HasValue)
                {
                    RenderCountryFlagArrowCalloutBox(_selectedCountryIso2, _selectedCountryAnchorScreenPt.Value, w, h);
                }
            }

            if (_hasPinnedGpsMarker)
            {
                double gvx, gvy, gvz, gsx, gsy, grz;
                LonLatToUnitSphere(_pinnedGpsLon, _pinnedGpsLat, out gvx, out gvy, out gvz);
                ProjectUnitVector(gvx, gvy, gvz, sinLon, cosLon, sinLat, cosLat, cx, cy, radius, out gsx, out gsy, out grz);
                if (grz >= 0.0)
                {
                    RenderPinnedGpsCoordinatePopup(new Point(gsx, gsy), w, h);
                }
            }
        }

        private void RenderPinnedGpsCoordinatePopup(Point anchor, double w, double h)
        {
            string ddShort = FormatApproximateGpsShort(_pinnedGpsLat, _pinnedGpsLon);
            string dmsStr = FormatApproximateGpsDms(_pinnedGpsLat, _pinnedGpsLon);
            string decPair = FormatDecimalGpsPair(_pinnedGpsLat, _pinnedGpsLon);

            StackPanel sp = new StackPanel { MaxWidth = 310 };
            Grid hdr = new Grid { Margin = new Thickness(0, 0, 0, 3) };
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock titleTb = WidgetTheme.MakeSingleLineText(
                "📍 APPROX. GPS COORDINATES",
                9.5,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            SetColumn(titleTb, 0);
            hdr.Children.Add(titleTb);

            Button copyBtn = WidgetTheme.MakeTacticalButton(
                "Copy",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushCardAltBg,
                WidgetTheme.BrushEmerald,
                new Thickness(5, 0.5, 5, 0.5));
            copyBtn.MinHeight = 18;
            copyBtn.FontSize = 8.6;
            copyBtn.Margin = new Thickness(6, 0, 3, 0);
            copyBtn.Click += delegate
            {
                try { Clipboard.SetText(ddShort + " (" + decPair + ")"); } catch { }
            };
            SetColumn(copyBtn, 1);
            hdr.Children.Add(copyBtn);

            Button closeBtn = WidgetTheme.MakeTacticalButton(
                "✕",
                WidgetTheme.BrushTextSecondary,
                Brushes.Transparent,
                Brushes.Transparent,
                new Thickness(4, 0, 4, 0));
            closeBtn.MinHeight = 18;
            closeBtn.FontSize = 9.2;
            closeBtn.Click += delegate { ClearPinnedGpsMarker(); };
            SetColumn(closeBtn, 2);
            hdr.Children.Add(closeBtn);
            sp.Children.Add(hdr);

            sp.Children.Add(WidgetTheme.MakeSingleLineText(
                ddShort,
                11.4,
                FontWeights.Bold,
                WidgetTheme.BrushSoftWhite,
                WidgetTheme.FontMono));
            sp.Children.Add(WidgetTheme.MakeSingleLineText(
                "DMS: " + dmsStr + "   ·   WGS84: " + decPair,
                9.0,
                FontWeights.SemiBold,
                StaticLonLatTextBr,
                WidgetTheme.FontMono));
            if (!string.IsNullOrEmpty(_pinnedGpsContextLabel))
            {
                sp.Children.Add(WidgetTheme.MakeSingleLineText(
                    "Surface: " + _pinnedGpsContextLabel,
                    9.1,
                    FontWeights.SemiBold,
                    WidgetTheme.BrushTextSecondary,
                    WidgetTheme.FontUi));
            }

            Border box = new Border
            {
                Tag = "GlobePopupCard",
                Background = WidgetTheme.FreezeBrush(Color.FromArgb(246, 9, 16, 30)),
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(1.4),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(9, 6, 9, 6),
                Child = sp
            };
            box.Measure(new Size(325, double.PositiveInfinity));
            double bw = box.DesiredSize.Width;
            double bh = box.DesiredSize.Height;

            bool placeRight = (anchor.X + bw + 20.0 <= w - 8.0);
            double boxLeft = placeRight
                ? (anchor.X + 14.0)
                : Math.Max(8.0, anchor.X - bw - 14.0);
            boxLeft = WidgetTheme.ClampSafe(boxLeft, 8.0, Math.Max(8.0, w - bw - 8.0));
            double boxTop = WidgetTheme.ClampSafe(anchor.Y - (bh * 0.5), 34.0, Math.Max(34.0, h - bh - 28.0));

            Line leader = new Line
            {
                X1 = anchor.X,
                Y1 = anchor.Y,
                X2 = placeRight ? boxLeft : (boxLeft + bw),
                Y2 = WidgetTheme.ClampSafe(anchor.Y, boxTop + 8.0, boxTop + bh - 8.0),
                Stroke = WidgetTheme.BrushCyan,
                StrokeThickness = 1.3,
                IsHitTestVisible = false
            };
            _popupLayer.Children.Add(leader);
            Canvas.SetLeft(box, boxLeft);
            Canvas.SetTop(box, boxTop);
            _popupLayer.Children.Add(box);
        }

        private void RenderCountryFlagArrowCalloutBox(string iso2, Point anchor, double w, double h)
        {
            CountryMeta meta = CountryCatalog.Lookup(iso2);
            string countryName = (meta != null && !string.IsNullOrEmpty(meta.Name) && meta.Name != "Unknown") ? meta.Name : iso2;
            if (string.IsNullOrEmpty(countryName) || countryName == iso2)
            {
                if (_cachedCountries3D != null)
                {
                    for (int i = 0; i < _cachedCountries3D.Count; i++)
                    {
                        if (string.Equals(_cachedCountries3D[i].Iso2, iso2, StringComparison.OrdinalIgnoreCase))
                        {
                            countryName = _cachedCountries3D[i].Name;
                            break;
                        }
                    }
                }
            }

            GlobeCountryMetric m;
            _countryMetrics.TryGetValue(iso2, out m);

            StackPanel row = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            double flagW = _isFullPageExpanded ? 54.0 : 46.0;
            double flagH = _isFullPageExpanded ? 36.0 : 31.0;
            FrameworkElement flagEl = CountryFlagDrawingRenderer.CreateFlagElement(iso2, flagW, flagH);
            flagEl.Margin = new Thickness(0, 0, 10, 0);
            row.Children.Add(flagEl);

            StackPanel col = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            string cleanCountryTitle = CountryCatalog.GetCleanFullCountryName(iso2, countryName);
            col.Children.Add(WidgetTheme.MakeSingleLineText(
                cleanCountryTitle + " (" + iso2.ToUpperInvariant() + ")",
                _isFullPageExpanded ? 12.4 : 11.6,
                FontWeights.Bold,
                WidgetTheme.BrushSoftWhite,
                WidgetTheme.FontUi));

            string geoSubLine = BuildCountrySubNationalSummaryLine(iso2, _selectedSubRegionDetail);
            if (!string.IsNullOrEmpty(geoSubLine))
            {
                col.Children.Add(WidgetTheme.MakeSingleLineText(
                    geoSubLine,
                    9.5,
                    FontWeights.SemiBold,
                    WidgetTheme.FreezeBrush(Color.FromRgb(250, 204, 21)),
                    WidgetTheme.FontUi));
            }

            string statsLine = m != null
                ? string.Format(CultureInfo.InvariantCulture, "Allowed: {0} · Logged: {1} · Blocked: {2}", m.AllowedCount, m.LoggedCount, m.BlockedCount)
                : "0 Active / Logged / Blocked";
            col.Children.Add(WidgetTheme.MakeSingleLineText(
                statsLine,
                9.6,
                FontWeights.SemiBold,
                (m != null && m.BlockedCount > 0) ? WidgetTheme.BrushCrimsonBright : WidgetTheme.BrushCyan,
                WidgetTheme.FontMono));
            row.Children.Add(col);

            Border box = new Border
            {
                Tag = "GlobePopupCard",
                Background = WidgetTheme.FreezeBrush(Color.FromArgb(244, 11, 18, 32)),
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(1.4),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 6, 10, 6),
                Child = row
            };
            box.ContextMenu = BuildCountryUniversalContextMenu(iso2, countryName);
            box.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
            double bw = box.DesiredSize.Width;
            double bh = box.DesiredSize.Height;

            bool placeBelow = (anchor.Y - bh - 14.0) < 8.0;
            double boxLeft = WidgetTheme.ClampSafe(anchor.X - (bw * 0.5), 8.0, Math.Max(8.0, w - bw - 8.0));
            double boxTop = placeBelow
                ? Math.Min(Math.Max(8.0, h - bh - 28.0), anchor.Y + 12.0)
                : Math.Max(8.0, anchor.Y - bh - 12.0);

            // Pointer arrow connecting the small flag box directly to the clicked country!
            double arrowTipX = WidgetTheme.ClampSafe(anchor.X, boxLeft + 10.0, boxLeft + bw - 10.0);
            double arrowBaseY = placeBelow ? boxTop : (boxTop + bh);
            double arrowTipY = placeBelow ? Math.Max(4.0, boxTop - 9.0) : Math.Min(h - 4.0, boxTop + bh + 9.0);
            Polygon arrow = new Polygon
            {
                Points = new PointCollection
                {
                    new Point(arrowTipX - 6.5, arrowBaseY),
                    new Point(arrowTipX + 6.5, arrowBaseY),
                    new Point(arrowTipX, arrowTipY)
                },
                Fill = WidgetTheme.FreezeBrush(Color.FromArgb(244, 11, 18, 32)),
                Stroke = WidgetTheme.BrushCyan,
                StrokeThickness = 1.2,
                IsHitTestVisible = false
            };

            _popupLayer.Children.Add(arrow);
            Canvas.SetLeft(box, boxLeft);
            Canvas.SetTop(box, boxTop);
            _popupLayer.Children.Add(box);
        }

        private void RenderEnlargedConnectionForensicPopup(GlobeConnectionPoint cp, Point anchor, double w, double h)
        {
            DomainInfrastructureProfile infra = DomainInfrastructureResolver.GetFastOrQueueAsync(
                cp.Domain != "—" ? cp.Domain : "",
                cp.RemoteIp);

            Brush postureBrush = cp.IsBlocked
                ? WidgetTheme.BrushCrimsonBright
                : (cp.IsLogged ? WidgetTheme.BrushAmberBright : WidgetTheme.BrushEmerald);

            StackPanel sp = new StackPanel { MaxWidth = 435 };

            // Header: Flag + Enlarged Target Domain/IP + Posture Badge + Close '✕'
            Grid hdr = new Grid { Margin = new Thickness(0, 0, 0, 5) };
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            FrameworkElement flagEl = CountryFlagDrawingRenderer.CreateFlagElement(cp.CountryCode, 36, 24);
            flagEl.Margin = new Thickness(0, 0, 8, 0);
            SetColumn(flagEl, 0);
            hdr.Children.Add(flagEl);

            TextBlock titleTb = WidgetTheme.MakeSingleLineText(cp.PrimaryTargetLabel, 11.6, FontWeights.Bold, WidgetTheme.BrushSoftWhite, WidgetTheme.FontMono);
            SetColumn(titleTb, 1);
            hdr.Children.Add(titleTb);

            Border verdictPill = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = postureBrush,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(3),
                Padding = new Thickness(5, 1, 5, 1),
                Margin = new Thickness(6, 0, 6, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = WidgetTheme.MakeSingleLineText(cp.Verdict ?? "ALLOWED", 9.0, FontWeights.Bold, postureBrush, WidgetTheme.FontMono)
            };
            SetColumn(verdictPill, 2);
            hdr.Children.Add(verdictPill);

            Button closeBtn = WidgetTheme.MakeTacticalButton("✕", WidgetTheme.BrushTextSecondary, Brushes.Transparent, Brushes.Transparent, new Thickness(4, 0, 4, 0));
            closeBtn.MinHeight = 18;
            closeBtn.FontSize = 9.5;
            closeBtn.Click += delegate
            {
                _selectedConnection = null;
                _selectedConnectionAnchorScreenPt = null;
                _renderSurface.InvalidateVisual();
                _popupLayer.Children.Clear();
            };
            SetColumn(closeBtn, 3);
            hdr.Children.Add(closeBtn);
            sp.Children.Add(hdr);

            StackPanel countryLine = CountryFlagDrawingRenderer.CreateCountryBadgeRow(
                cp.CountryCode,
                cp.CountryName,
                22,
                15,
                10.2,
                FontWeights.Bold,
                WidgetTheme.BrushSoftWhite,
                WidgetTheme.FontUi,
                "Country: ");
            countryLine.Margin = new Thickness(0, 0, 0, 2);
            sp.Children.Add(countryLine);

            string hostedCs = cp.FormatFullCityState(infra);
            string regCs = (infra != null && !infra.IsPrivateOrLocal) ? infra.FormatRegistrantCityState() : "";
            string dnsCs = (infra != null && !infra.IsPrivateOrLocal) ? infra.FormatPrimaryDnsCityState() : "";
            if (!string.IsNullOrEmpty(hostedCs))
            {
                string locLine = "Hosted City/State: " + hostedCs;
                if (!string.IsNullOrEmpty(regCs) && !string.Equals(hostedCs, regCs, StringComparison.OrdinalIgnoreCase))
                {
                    locLine += "  ·  Registered: " + regCs + (!string.IsNullOrEmpty(infra.RegistrantCountry) ? (" [" + infra.RegistrantCountry + "]") : "");
                }
                sp.Children.Add(MakeDetailLine(locLine, WidgetTheme.BrushEmerald));
            }
            else if (!string.IsNullOrEmpty(regCs))
            {
                sp.Children.Add(MakeDetailLine(
                    "Registered City/State: " + regCs + (!string.IsNullOrEmpty(infra.RegistrantCountry) ? (" [" + infra.RegistrantCountry + "]") : ""),
                    WidgetTheme.BrushEmerald));
            }
            if (!string.IsNullOrEmpty(dnsCs) && !string.Equals(dnsCs, hostedCs, StringComparison.OrdinalIgnoreCase))
            {
                sp.Children.Add(MakeDetailLine("DNS (NS) City/State: " + dnsCs, WidgetTheme.BrushCyan));
            }

            string ipProtoLine = string.Format(CultureInfo.InvariantCulture,
                "IP: {0}{1} ({2}){3}",
                !string.IsNullOrEmpty(cp.RemoteIp) ? cp.RemoteIp : "—",
                cp.RemotePort > 0 ? (":" + cp.RemotePort.ToString(CultureInfo.InvariantCulture)) : "",
                !string.IsNullOrEmpty(cp.Protocol) ? cp.Protocol : "TCP",
                !string.IsNullOrEmpty(hostedCs) ? ("  ·  " + hostedCs) : "");
            sp.Children.Add(MakeDetailLine(ipProtoLine, WidgetTheme.BrushCyan));

            string procLine = string.Format(CultureInfo.InvariantCulture,
                "Process: {0}{1}  ·  Traffic: {2}",
                !string.IsNullOrEmpty(cp.ProcessName) ? cp.ProcessName : "Observed Flow",
                cp.Pid > 0 ? (" (PID " + cp.Pid.ToString(CultureInfo.InvariantCulture) + ")") : "",
                cp.TotalBytes > 0
                    ? (ForensicTransferStore.FormatByteSize(cp.TotalBytes) + (cp.CalloutCount > 0 ? (" · " + cp.CalloutCount + "x") : ""))
                    : (cp.CalloutCount > 0 ? (cp.CalloutCount + " callout(s)") : "Live Socket"));
            sp.Children.Add(MakeDetailLine(procLine, WidgetTheme.BrushTextPrimary));

            if (!string.IsNullOrEmpty(cp.ExecutablePath))
            {
                sp.Children.Add(MakeDetailLine("Binary: " + cp.ExecutablePath, WidgetTheme.BrushTextSecondary));
            }

            // 3-Layer Infrastructure Attribution (Registrar, Authoritative NS, Web Hosting/CDN)
            sp.Children.Add(MakeDetailLine("1. REG: " + (infra != null && !string.IsNullOrEmpty(infra.RegistrationSummary) ? infra.RegistrationSummary : "—"), WidgetTheme.BrushTextSecondary));
            sp.Children.Add(MakeDetailLine("2. NS:  " + (infra != null && !string.IsNullOrEmpty(infra.AuthoritativeDnsSummary) ? infra.AuthoritativeDnsSummary : "—"), WidgetTheme.BrushTextSecondary));
            sp.Children.Add(MakeDetailLine("3. HOST: " + (infra != null && !string.IsNullOrEmpty(infra.WebHostingSummary) ? infra.WebHostingSummary : "—"), WidgetTheme.BrushEmerald));
            sp.Children.Add(MakeDetailLine("Right-click card or pin for Firewall & Forensic actions" + (_isDashboardMode ? " + Go to Heatmap" : ""), WidgetTheme.BrushTextMuted));

            Border card = new Border
            {
                Tag = "GlobePopupCard",
                Background = WidgetTheme.FreezeBrush(Color.FromArgb(248, 10, 16, 29)),
                BorderBrush = postureBrush,
                BorderThickness = new Thickness(1.5),
                CornerRadius = new CornerRadius(7),
                Padding = new Thickness(11, 8, 11, 8),
                Child = sp
            };
            card.ContextMenu = BuildConnectionUniversalContextMenu(cp);
            card.Measure(new Size(455, double.PositiveInfinity));
            double cw = card.DesiredSize.Width;
            double ch = card.DesiredSize.Height;

            bool placeRight = (anchor.X + cw + 22.0 <= w - 8.0);
            double cardLeft = placeRight
                ? (anchor.X + 14.0)
                : Math.Max(8.0, anchor.X - cw - 14.0);
            cardLeft = WidgetTheme.ClampSafe(cardLeft, 8.0, Math.Max(8.0, w - cw - 8.0));
            double cardTop = WidgetTheme.ClampSafe(anchor.Y - (ch * 0.45), 8.0, Math.Max(8.0, h - ch - 28.0));

            Line leader = new Line
            {
                X1 = anchor.X,
                Y1 = anchor.Y,
                X2 = placeRight ? cardLeft : (cardLeft + cw),
                Y2 = WidgetTheme.ClampSafe(anchor.Y, cardTop + 10.0, cardTop + ch - 10.0),
                Stroke = postureBrush,
                StrokeThickness = 1.4,
                IsHitTestVisible = false
            };
            _popupLayer.Children.Add(leader);
            Canvas.SetLeft(card, cardLeft);
            Canvas.SetTop(card, cardTop);
            _popupLayer.Children.Add(card);
        }

        private readonly List<string> _lastRenderedPinLabels = new List<string>();
        public IList<string> LastRenderedPinLabelsForVerify
        {
            get { return _lastRenderedPinLabels.AsReadOnly(); }
        }

        public IList<GlobeConnectionPoint> ConnectionsForVerify
        {
            get { return _connections != null ? _connections.AsReadOnly() : new List<GlobeConnectionPoint>().AsReadOnly(); }
        }

        public void RefreshInfrastructureLabels()
        {
            // Snap any asynchronous DNS/RDAP-resolved pins out of country-centroid fallbacks to their exact hosted City & State coordinates!
            if (_connections != null && _connections.Count > 0)
            {
                for (int i = 0; i < _connections.Count; i++)
                {
                    GlobeConnectionPoint cp = _connections[i];
                    if (cp == null) continue;
                    if (cp.IsCountryCentroidFallback || string.IsNullOrEmpty(cp.City))
                    {
                        GeoCityLookupResult resolvedGeo;
                        string fbCs;
                        string cleanDom = (cp.Domain != null && cp.Domain != "—") ? cp.Domain : "";
                        if (DomainInfrastructureResolver.TryResolveEndpointGeoCity(cleanDom, cp.RemoteIp, out resolvedGeo, out fbCs) &&
                            resolvedGeo.Found &&
                            (Math.Abs(resolvedGeo.Longitude) > 0.01 || Math.Abs(resolvedGeo.Latitude) > 0.01) &&
                            (string.IsNullOrEmpty(cp.CountryCode) || string.IsNullOrEmpty(resolvedGeo.CountryCode) ||
                             string.Equals(cp.CountryCode, resolvedGeo.CountryCode, StringComparison.OrdinalIgnoreCase)))
                        {
                            cp.Longitude = resolvedGeo.Longitude;
                            cp.Latitude = resolvedGeo.Latitude;
                            if (!string.IsNullOrEmpty(resolvedGeo.City)) cp.City = resolvedGeo.City;
                            if (!string.IsNullOrEmpty(resolvedGeo.Region)) cp.Region = resolvedGeo.Region;
                            cp.IsCountryCentroidFallback = false;
                        }
                    }
                }
            }

            int nowTick = Environment.TickCount;
            if (unchecked(nowTick - _lastInfraRefreshTick) < 120 && _selectedConnection == null)
            {
                return;
            }
            _lastInfraRefreshTick = nowTick;

            if (_renderSurface != null)
            {
                _renderSurface.InvalidateVisual();
            }
            if (_popupLayer != null && (_selectedConnection != null || !string.IsNullOrEmpty(_selectedCountryIso2) || _hasPinnedGpsMarker))
            {
                RebuildActivePopupOverlay();
            }
        }

        public string GetPopupSummaryTextForVerify()
        {
            if (_popupLayer == null || _popupLayer.Children.Count == 0) return "";
            System.Text.StringBuilder sb = new System.Text.StringBuilder();
            for (int i = 0; i < _popupLayer.Children.Count; i++)
            {
                Border b = _popupLayer.Children[i] as Border;
                if (b != null && b.Child is Panel)
                {
                    CollectPanelTexts((Panel)b.Child, sb);
                }
            }
            return sb.ToString();
        }

        private static void CollectPanelTexts(Panel p, System.Text.StringBuilder sb)
        {
            if (p == null) return;
            for (int i = 0; i < p.Children.Count; i++)
            {
                UIElement el = p.Children[i];
                TextBlock tb = el as TextBlock;
                if (tb != null && !string.IsNullOrEmpty(tb.Text))
                {
                    sb.AppendLine(tb.Text);
                }
                else if (el is Panel)
                {
                    CollectPanelTexts((Panel)el, sb);
                }
                else if (el is Border && ((Border)el).Child is TextBlock)
                {
                    sb.AppendLine((((TextBlock)((Border)el).Child).Text ?? ""));
                }
            }
        }

        private static TextBlock MakeDetailLine(string text, Brush fg)
        {
            return new TextBlock
            {
                Text = text ?? "",
                FontFamily = WidgetTheme.FontMono,
                FontSize = 9.5,
                Foreground = fg,
                TextTrimming = TextTrimming.CharacterEllipsis,
                MaxHeight = 46,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 1.5, 0, 0)
            };
        }
    }
}
