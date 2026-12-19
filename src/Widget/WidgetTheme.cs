using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using Microsoft.Win32;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    public sealed class VerdictForegroundConverter : IValueConverter
    {
        public static readonly VerdictForegroundConverter Instance = new VerdictForegroundConverter();

        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            string s = (value as string ?? "").Trim().ToUpperInvariant();
            if (s == "BLOCKED" || s == "WOULD-BLOCK" || s.StartsWith("BLOCK", StringComparison.Ordinal))
            {
                return WidgetTheme.BrushCrimsonBright;
            }
            if (s == "LOGGED" || s == "MONITOR" || s == "MONITOR-ALERT" || s.StartsWith("NON-", StringComparison.Ordinal))
            {
                return WidgetTheme.BrushAmberBright;
            }
            if (s == "ALLOWED")
            {
                return WidgetTheme.BrushEmerald;
            }
            return WidgetTheme.BrushTextPrimary;
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            return Binding.DoNothing;
        }
    }

    public sealed class WhoisCyanBrushConverter : IValueConverter
    {
        public static readonly WhoisCyanBrushConverter Foreground = new WhoisCyanBrushConverter(false);
        public static readonly WhoisCyanBrushConverter Background = new WhoisCyanBrushConverter(true);
        private readonly bool _isDimBg;

        private WhoisCyanBrushConverter(bool isDimBg)
        {
            _isDimBg = isDimBg;
        }

        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            return _isDimBg ? WidgetTheme.BrushCyanDim : WidgetTheme.BrushCyan;
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            return Binding.DoNothing;
        }
    }

    public enum BrightnessZone
    {
        MainDashboard = 0,
        TopBanner = 1,
        MinimizedBanner = 2
    }

    public static class WidgetTheme
    {
        private enum ThemeColorChannel
        {
            FixedSurface = 0,
            Neutral = 1,
            Green = 2,
            Red = 3,
            Amber = 4,
            Cyan = 5
        }

        private enum ThemeSlotId
        {
            WindowBg = 0,
            HeaderBg,
            CardBg,
            CardAltBg,
            InputBg,
            RowAltBg,
            RowSelectBg,
            Border,
            BorderBright,
            TextPrimary,
            TextSecondary,
            TextMuted,
            SoftWhite,
            Emerald,
            EmeraldDim,
            Crimson,
            CrimsonBright,
            CrimsonDim,
            CrimsonFlashFill,
            BannerCrimsonTintBg,
            Amber,
            AmberBright,
            AmberDim,
            AmberFlashFill,
            BannerAmberTintBg,
            FlashDarkText,
            Cyan,
            CyanDim,
            SlateGrey,
            SlateGreyBright,
            SlateGreyBorder,
            SlateGreyDim,
            GentleOrange,
            GentleOrangeSoft,
            GentleOrangeDim
        }

        private sealed class ThemeSlotSpec
        {
            public ThemeSlotId Id;
            public byte A;
            public byte R;
            public byte G;
            public byte B;
            public ThemeColorChannel Channel;
            public bool IsSubtleBorderOrTint;
        }

        private static readonly object PaletteSync = new object();
        private static readonly Dictionary<ThemeSlotId, ThemeSlotSpec> SlotSpecs = new Dictionary<ThemeSlotId, ThemeSlotSpec>();
        private static readonly Dictionary<ThemeSlotId, ThemeSlotSpec> LightSlotSpecs = new Dictionary<ThemeSlotId, ThemeSlotSpec>();
        private static readonly Dictionary<Brush, ThemeSlotId> BrushToSlot = new Dictionary<Brush, ThemeSlotId>();
        private static readonly Dictionary<ThemeSlotId, SolidColorBrush> MainZoneBrushes = new Dictionary<ThemeSlotId, SolidColorBrush>();
        private static readonly Dictionary<ThemeSlotId, SolidColorBrush> TopZoneBrushes = new Dictionary<ThemeSlotId, SolidColorBrush>();
        private static readonly Dictionary<ThemeSlotId, SolidColorBrush> MinBannerZoneBrushes = new Dictionary<ThemeSlotId, SolidColorBrush>();

        // WinSentinel Obsidian & Cyber-Emerald Theme Palette (all SolidColorBrushes are Frozen for 100% WPF template/seal safety)
        public static SolidColorBrush BrushWindowBg { get; private set; }
        public static SolidColorBrush BrushHeaderBg { get; private set; }
        public static SolidColorBrush BrushCardBg { get; private set; }
        public static SolidColorBrush BrushCardAltBg { get; private set; }
        public static SolidColorBrush BrushInputBg { get; private set; }
        public static SolidColorBrush BrushRowAltBg { get; private set; }
        public static SolidColorBrush BrushRowSelectBg { get; private set; }
        public static SolidColorBrush BrushBorder { get; private set; }
        public static SolidColorBrush BrushBorderBright { get; private set; }

        public static SolidColorBrush BrushTextPrimary { get; private set; }
        public static SolidColorBrush BrushTextSecondary { get; private set; }
        public static SolidColorBrush BrushTextMuted { get; private set; }
        public static SolidColorBrush BrushSoftWhite { get; private set; }

        public static SolidColorBrush BrushEmerald { get; private set; }
        public static SolidColorBrush BrushEmeraldDim { get; private set; }
        public static SolidColorBrush BrushCrimson { get; private set; }
        public static SolidColorBrush BrushCrimsonBright { get; private set; }
        public static SolidColorBrush BrushCrimsonDim { get; private set; }
        public static SolidColorBrush BrushCrimsonFlashFill { get; private set; }
        public static SolidColorBrush BrushBannerCrimsonTintBg { get; private set; }
        public static SolidColorBrush BrushAmber { get; private set; }
        public static SolidColorBrush BrushAmberBright { get; private set; }
        public static SolidColorBrush BrushAmberDim { get; private set; }
        public static SolidColorBrush BrushAmberFlashFill { get; private set; }
        public static SolidColorBrush BrushBannerAmberTintBg { get; private set; }
        public static SolidColorBrush BrushFlashDarkText { get; private set; }
        public static SolidColorBrush BrushCyan { get; private set; }
        public static SolidColorBrush BrushCyanDim { get; private set; }

        // Clean Slate-Silver Grey for Local Network (LAN) status pills, banner & tab navigation
        public static SolidColorBrush BrushSlateGrey { get; private set; }
        public static SolidColorBrush BrushSlateGreyBright { get; private set; }
        public static SolidColorBrush BrushSlateGreyBorder { get; private set; }
        public static SolidColorBrush BrushSlateGreyDim { get; private set; }

        // Gentle warm orange for operator-added custom region & block policy checkboxes
        public static SolidColorBrush BrushGentleOrange { get; private set; }

        // Deep Royal Purple outer window frame outline so WinSecurePC stands apart crisply from other dark desktop screens
        public static readonly SolidColorBrush BrushRoyalPurpleOutline = FreezeBrush(Color.FromRgb(124, 58, 237));
        public static readonly SolidColorBrush BrushRoyalPurpleDeep = FreezeBrush(Color.FromRgb(109, 40, 217));
        public static readonly SolidColorBrush BrushRoyalPurpleDim = FreezeBrush(Color.FromArgb(46, 124, 58, 237));

        public static SolidColorBrush FreezeBrush(Color c)
        {
            SolidColorBrush b = new SolidColorBrush(c);
            b.Freeze();
            return b;
        }
        public static SolidColorBrush BrushGentleOrangeSoft { get; private set; }
        public static SolidColorBrush BrushGentleOrangeDim { get; private set; }

        public static readonly FontFamily FontUi = new FontFamily("Segoe UI");
        public static readonly FontFamily FontMono = new FontFamily("Consolas");

        static WidgetTheme()
        {
            RegisterSlot(ThemeSlotId.WindowBg, 255, 7, 11, 18, ThemeColorChannel.FixedSurface, false);
            RegisterSlot(ThemeSlotId.HeaderBg, 255, 11, 17, 27, ThemeColorChannel.FixedSurface, true);
            RegisterSlot(ThemeSlotId.CardBg, 255, 14, 22, 34, ThemeColorChannel.FixedSurface, true);
            RegisterSlot(ThemeSlotId.CardAltBg, 255, 18, 29, 44, ThemeColorChannel.FixedSurface, true);
            RegisterSlot(ThemeSlotId.InputBg, 255, 9, 15, 24, ThemeColorChannel.FixedSurface, false);
            RegisterSlot(ThemeSlotId.RowAltBg, 255, 12, 19, 30, ThemeColorChannel.FixedSurface, true);
            RegisterSlot(ThemeSlotId.RowSelectBg, 255, 16, 56, 46, ThemeColorChannel.Green, true);
            RegisterSlot(ThemeSlotId.Border, 255, 26, 46, 56, ThemeColorChannel.Neutral, true);
            RegisterSlot(ThemeSlotId.BorderBright, 255, 32, 108, 78, ThemeColorChannel.Green, false);

            // Soft off-white / silver-grey mix (~84% white / 16% cool grey — crisp readability without harsh pure-white glare)
            RegisterSlot(ThemeSlotId.TextPrimary, 255, 194, 203, 214, ThemeColorChannel.Neutral, false);
            RegisterSlot(ThemeSlotId.TextSecondary, 255, 152, 168, 186, ThemeColorChannel.Neutral, false);
            RegisterSlot(ThemeSlotId.TextMuted, 255, 104, 122, 142, ThemeColorChannel.Neutral, false);

            RegisterSlot(ThemeSlotId.Emerald, 255, 0, 224, 112, ThemeColorChannel.Green, false);
            RegisterSlot(ThemeSlotId.EmeraldDim, 40, 0, 224, 112, ThemeColorChannel.Green, true);
            RegisterSlot(ThemeSlotId.Crimson, 255, 244, 63, 94, ThemeColorChannel.Red, false);
            RegisterSlot(ThemeSlotId.CrimsonBright, 255, 255, 86, 114, ThemeColorChannel.Red, false);
            RegisterSlot(ThemeSlotId.CrimsonDim, 44, 244, 63, 94, ThemeColorChannel.Red, true);
            RegisterSlot(ThemeSlotId.CrimsonFlashFill, 228, 244, 63, 94, ThemeColorChannel.Red, false);
            RegisterSlot(ThemeSlotId.BannerCrimsonTintBg, 255, 38, 10, 18, ThemeColorChannel.Red, true);
            RegisterSlot(ThemeSlotId.Amber, 255, 245, 158, 11, ThemeColorChannel.Amber, false);
            RegisterSlot(ThemeSlotId.AmberBright, 255, 252, 200, 38, ThemeColorChannel.Amber, false);
            RegisterSlot(ThemeSlotId.AmberDim, 44, 245, 158, 11, ThemeColorChannel.Amber, true);
            RegisterSlot(ThemeSlotId.AmberFlashFill, 232, 245, 158, 11, ThemeColorChannel.Amber, false);
            RegisterSlot(ThemeSlotId.BannerAmberTintBg, 255, 38, 23, 7, ThemeColorChannel.Amber, true);
            RegisterSlot(ThemeSlotId.FlashDarkText, 255, 8, 12, 18, ThemeColorChannel.FixedSurface, false);
            RegisterSlot(ThemeSlotId.Cyan, 255, 56, 189, 248, ThemeColorChannel.Cyan, false);
            RegisterSlot(ThemeSlotId.CyanDim, 35, 56, 189, 248, ThemeColorChannel.Cyan, true);

            RegisterSlot(ThemeSlotId.SlateGrey, 255, 178, 191, 206, ThemeColorChannel.Neutral, false);
            RegisterSlot(ThemeSlotId.SlateGreyBright, 255, 188, 198, 210, ThemeColorChannel.Neutral, false);
            RegisterSlot(ThemeSlotId.SlateGreyBorder, 255, 120, 138, 160, ThemeColorChannel.Neutral, false);
            RegisterSlot(ThemeSlotId.SlateGreyDim, 44, 148, 163, 184, ThemeColorChannel.Neutral, true);
            RegisterSlot(ThemeSlotId.SoftWhite, 255, 214, 221, 230, ThemeColorChannel.Neutral, false);

            RegisterSlot(ThemeSlotId.GentleOrange, 255, 251, 146, 60, ThemeColorChannel.Amber, false);
            RegisterSlot(ThemeSlotId.GentleOrangeSoft, 255, 253, 186, 116, ThemeColorChannel.Amber, false);
            RegisterSlot(ThemeSlotId.GentleOrangeDim, 44, 251, 146, 60, ThemeColorChannel.Amber, true);

            // Clean, high-contrast Tactical Alabaster/Slate Light Mode palette (>= 4.8:1 WCAG contrast)
            RegisterLightSlot(ThemeSlotId.WindowBg, 255, 241, 245, 249, ThemeColorChannel.FixedSurface, false);
            RegisterLightSlot(ThemeSlotId.HeaderBg, 255, 226, 232, 240, ThemeColorChannel.FixedSurface, true);
            RegisterLightSlot(ThemeSlotId.CardBg, 255, 248, 250, 252, ThemeColorChannel.FixedSurface, true);
            RegisterLightSlot(ThemeSlotId.CardAltBg, 255, 235, 241, 247, ThemeColorChannel.FixedSurface, true);
            RegisterLightSlot(ThemeSlotId.InputBg, 255, 255, 255, 255, ThemeColorChannel.FixedSurface, false);
            RegisterLightSlot(ThemeSlotId.RowAltBg, 255, 241, 245, 249, ThemeColorChannel.FixedSurface, true);
            RegisterLightSlot(ThemeSlotId.RowSelectBg, 255, 209, 250, 229, ThemeColorChannel.Green, true);
            RegisterLightSlot(ThemeSlotId.Border, 255, 188, 200, 216, ThemeColorChannel.Neutral, true);
            RegisterLightSlot(ThemeSlotId.BorderBright, 255, 16, 158, 112, ThemeColorChannel.Green, false);

            RegisterLightSlot(ThemeSlotId.TextPrimary, 255, 15, 23, 42, ThemeColorChannel.Neutral, false);
            RegisterLightSlot(ThemeSlotId.TextSecondary, 255, 51, 65, 85, ThemeColorChannel.Neutral, false);
            RegisterLightSlot(ThemeSlotId.TextMuted, 255, 100, 116, 139, ThemeColorChannel.Neutral, false);
            RegisterLightSlot(ThemeSlotId.SoftWhite, 255, 15, 23, 42, ThemeColorChannel.Neutral, false);

            RegisterLightSlot(ThemeSlotId.Emerald, 255, 5, 150, 105, ThemeColorChannel.Green, false);
            RegisterLightSlot(ThemeSlotId.EmeraldDim, 42, 5, 150, 105, ThemeColorChannel.Green, true);
            RegisterLightSlot(ThemeSlotId.Crimson, 255, 220, 38, 38, ThemeColorChannel.Red, false);
            RegisterLightSlot(ThemeSlotId.CrimsonBright, 255, 185, 28, 28, ThemeColorChannel.Red, false);
            RegisterLightSlot(ThemeSlotId.CrimsonDim, 38, 220, 38, 38, ThemeColorChannel.Red, true);
            RegisterLightSlot(ThemeSlotId.CrimsonFlashFill, 228, 220, 38, 38, ThemeColorChannel.Red, false);
            RegisterLightSlot(ThemeSlotId.BannerCrimsonTintBg, 255, 254, 226, 226, ThemeColorChannel.Red, true);
            RegisterLightSlot(ThemeSlotId.Amber, 255, 217, 119, 6, ThemeColorChannel.Amber, false);
            RegisterLightSlot(ThemeSlotId.AmberBright, 255, 180, 83, 9, ThemeColorChannel.Amber, false);
            RegisterLightSlot(ThemeSlotId.AmberDim, 40, 217, 119, 6, ThemeColorChannel.Amber, true);
            RegisterLightSlot(ThemeSlotId.AmberFlashFill, 232, 217, 119, 6, ThemeColorChannel.Amber, false);
            RegisterLightSlot(ThemeSlotId.BannerAmberTintBg, 255, 254, 243, 199, ThemeColorChannel.Amber, true);
            RegisterLightSlot(ThemeSlotId.FlashDarkText, 255, 255, 255, 255, ThemeColorChannel.FixedSurface, false);
            RegisterLightSlot(ThemeSlotId.Cyan, 255, 2, 132, 199, ThemeColorChannel.Cyan, false);
            RegisterLightSlot(ThemeSlotId.CyanDim, 36, 2, 132, 199, ThemeColorChannel.Cyan, true);

            RegisterLightSlot(ThemeSlotId.SlateGrey, 255, 71, 85, 105, ThemeColorChannel.Neutral, false);
            RegisterLightSlot(ThemeSlotId.SlateGreyBright, 255, 30, 41, 59, ThemeColorChannel.Neutral, false);
            RegisterLightSlot(ThemeSlotId.SlateGreyBorder, 255, 148, 163, 184, ThemeColorChannel.Neutral, false);
            RegisterLightSlot(ThemeSlotId.SlateGreyDim, 40, 100, 116, 139, ThemeColorChannel.Neutral, true);

            RegisterLightSlot(ThemeSlotId.GentleOrange, 255, 217, 93, 14, ThemeColorChannel.Amber, false);
            RegisterLightSlot(ThemeSlotId.GentleOrangeSoft, 255, 194, 65, 12, ThemeColorChannel.Amber, false);
            RegisterLightSlot(ThemeSlotId.GentleOrangeDim, 38, 234, 88, 12, ThemeColorChannel.Amber, true);

            RebuildPaletteForSettings(UserDisplaySettings.Current);
        }

        private static void RegisterSlot(ThemeSlotId id, byte a, byte r, byte g, byte b, ThemeColorChannel channel, bool subtle)
        {
            SlotSpecs[id] = new ThemeSlotSpec
            {
                Id = id,
                A = a,
                R = r,
                G = g,
                B = b,
                Channel = channel,
                IsSubtleBorderOrTint = subtle
            };
        }

        private static void RegisterLightSlot(ThemeSlotId id, byte a, byte r, byte g, byte b, ThemeColorChannel channel, bool subtle)
        {
            LightSlotSpecs[id] = new ThemeSlotSpec
            {
                Id = id,
                A = a,
                R = r,
                G = g,
                B = b,
                Channel = channel,
                IsSubtleBorderOrTint = subtle
            };
        }

        private static SolidColorBrush Frozen(byte r, byte g, byte b)
        {
            SolidColorBrush br = new SolidColorBrush(Color.FromRgb(r, g, b));
            br.Freeze();
            return br;
        }

        private static SolidColorBrush FrozenAlpha(byte a, byte r, byte g, byte b)
        {
            SolidColorBrush br = new SolidColorBrush(Color.FromArgb(a, r, g, b));
            br.Freeze();
            return br;
        }

        private static Color ScaleSlotColor(ThemeSlotSpec spec, double zonePct, UserDisplaySettings s)
        {
            if (s != null && s.IsLightMode)
            {
                // In Light Mode, keep crisp dark ink text and clean alabaster surfaces without dark-mode luminance boosting
                if (spec.Channel == ThemeColorChannel.FixedSurface || spec.Channel == ThemeColorChannel.Neutral)
                {
                    return Color.FromArgb(spec.A, spec.R, spec.G, spec.B);
                }
                double lightChPct = 100.0;
                switch (spec.Channel)
                {
                    case ThemeColorChannel.Green: lightChPct = s.GreenBrightnessPct; break;
                    case ThemeColorChannel.Red: lightChPct = s.RedBrightnessPct; break;
                    case ThemeColorChannel.Amber: lightChPct = s.AmberBrightnessPct; break;
                    case ThemeColorChannel.Cyan: lightChPct = s.CyanBrightnessPct; break;
                }
                double lf = ClampSafe(lightChPct / 100.0, 0.55, 1.25);
                return Color.FromArgb(
                    spec.A,
                    ClampByte(Math.Round(spec.R * lf)),
                    ClampByte(Math.Round(spec.G * lf)),
                    ClampByte(Math.Round(spec.B * lf)));
            }

            if (spec.Channel == ThemeColorChannel.FixedSurface)
            {
                if (!spec.IsSubtleBorderOrTint)
                {
                    return Color.FromArgb(spec.A, spec.R, spec.G, spec.B);
                }
                double surfFactor = ClampSafe((s.DashboardBrightnessPct / 100.0) * (zonePct / 100.0), 0.65, 1.35);
                double gentle = 1.0 + ((surfFactor - 1.0) * 0.35);
                return Color.FromArgb(
                    spec.A,
                    ClampByte(Math.Round(spec.R * gentle)),
                    ClampByte(Math.Round(spec.G * gentle)),
                    ClampByte(Math.Round(spec.B * gentle)));
            }

            double channelPct = 100.0;
            switch (spec.Channel)
            {
                case ThemeColorChannel.Green: channelPct = s.GreenBrightnessPct; break;
                case ThemeColorChannel.Red: channelPct = s.RedBrightnessPct; break;
                case ThemeColorChannel.Amber: channelPct = s.AmberBrightnessPct; break;
                case ThemeColorChannel.Cyan: channelPct = s.CyanBrightnessPct; break;
                default: channelPct = s.NeutralBrightnessPct; break;
            }

            // Safe floor (>= 0.40) guarantees colors can be dimmed comfortably without ever turning invisible black
            double rawFactor = (s.DashboardBrightnessPct / 100.0) * (zonePct / 100.0) * (channelPct / 100.0);
            double factor = ClampSafe(rawFactor, 0.40, 1.65);

            double nr;
            double ng;
            double nb;
            byte na = spec.A;

            if (factor <= 1.0)
            {
                nr = spec.R * factor;
                ng = spec.G * factor;
                nb = spec.B * factor;
                if (spec.A < 255)
                {
                    na = ClampByte(Math.Max(16.0, Math.Round(spec.A * (0.52 + 0.48 * factor))));
                }
            }
            else
            {
                double boost = factor - 1.0; // 0.0 .. 0.65
                double lift = spec.IsSubtleBorderOrTint ? (boost * 0.14) : (boost * 0.34);
                double r1 = Math.Min(255.0, spec.R * factor);
                double g1 = Math.Min(255.0, spec.G * factor);
                double b1 = Math.Min(255.0, spec.B * factor);
                nr = r1 + ((255.0 - r1) * lift);
                ng = g1 + ((255.0 - g1) * lift);
                nb = b1 + ((255.0 - b1) * lift);
                if (spec.A < 255)
                {
                    na = ClampByte(Math.Min(135.0, Math.Round(spec.A * (1.0 + boost * 0.85))));
                }
            }

            // Anti-glare eye-comfort ceiling on neutral primary text: keep soft white/grey mix (more white than grey, never glaring pure #FFFFFF)
            if (spec.Id == ThemeSlotId.TextPrimary || spec.Id == ThemeSlotId.SlateGreyBright)
            {
                if (nr > 218.0) nr = 218.0;
                if (ng > 225.0) ng = 225.0;
                if (nb > 234.0) nb = 234.0;
            }

            return Color.FromArgb(na, ClampByte(Math.Round(nr)), ClampByte(Math.Round(ng)), ClampByte(Math.Round(nb)));
        }

        private static byte ClampByte(double v)
        {
            if (v <= 0.0) return 0;
            if (v >= 255.0) return 255;
            return (byte)v;
        }

        public static void RebuildPaletteForSettings(UserDisplaySettings settings)
        {
            UserDisplaySettings s = (settings ?? UserDisplaySettings.Current).Clone();
            lock (PaletteSync)
            {
                Dictionary<ThemeSlotId, ThemeSlotSpec> activeSpecs = s.IsLightMode ? LightSlotSpecs : SlotSpecs;
                foreach (KeyValuePair<ThemeSlotId, ThemeSlotSpec> kv in activeSpecs)
                {
                    ThemeSlotId id = kv.Key;
                    ThemeSlotSpec spec = kv.Value;

                    SolidColorBrush mainBr = new SolidColorBrush(ScaleSlotColor(spec, 100.0, s));
                    mainBr.Freeze();
                    MainZoneBrushes[id] = mainBr;
                    BrushToSlot[mainBr] = id;

                    SolidColorBrush topBr = new SolidColorBrush(ScaleSlotColor(spec, s.TopBannerBrightnessPct, s));
                    topBr.Freeze();
                    TopZoneBrushes[id] = topBr;
                    BrushToSlot[topBr] = id;

                    SolidColorBrush minBr = new SolidColorBrush(ScaleSlotColor(spec, s.MinimizedBannerBrightnessPct, s));
                    minBr.Freeze();
                    MinBannerZoneBrushes[id] = minBr;
                    BrushToSlot[minBr] = id;
                }

                BrushWindowBg = MainZoneBrushes[ThemeSlotId.WindowBg];
                BrushHeaderBg = MainZoneBrushes[ThemeSlotId.HeaderBg];
                BrushCardBg = MainZoneBrushes[ThemeSlotId.CardBg];
                BrushCardAltBg = MainZoneBrushes[ThemeSlotId.CardAltBg];
                BrushInputBg = MainZoneBrushes[ThemeSlotId.InputBg];
                BrushRowAltBg = MainZoneBrushes[ThemeSlotId.RowAltBg];
                BrushRowSelectBg = MainZoneBrushes[ThemeSlotId.RowSelectBg];
                BrushBorder = MainZoneBrushes[ThemeSlotId.Border];
                BrushBorderBright = MainZoneBrushes[ThemeSlotId.BorderBright];

                BrushTextPrimary = MainZoneBrushes[ThemeSlotId.TextPrimary];
                BrushTextSecondary = MainZoneBrushes[ThemeSlotId.TextSecondary];
                BrushTextMuted = MainZoneBrushes[ThemeSlotId.TextMuted];
                BrushSoftWhite = MainZoneBrushes[ThemeSlotId.SoftWhite];

                BrushEmerald = MainZoneBrushes[ThemeSlotId.Emerald];
                BrushEmeraldDim = MainZoneBrushes[ThemeSlotId.EmeraldDim];
                BrushCrimson = MainZoneBrushes[ThemeSlotId.Crimson];
                BrushCrimsonBright = MainZoneBrushes[ThemeSlotId.CrimsonBright];
                BrushCrimsonDim = MainZoneBrushes[ThemeSlotId.CrimsonDim];
                BrushCrimsonFlashFill = MainZoneBrushes[ThemeSlotId.CrimsonFlashFill];
                BrushBannerCrimsonTintBg = MainZoneBrushes[ThemeSlotId.BannerCrimsonTintBg];
                BrushAmber = MainZoneBrushes[ThemeSlotId.Amber];
                BrushAmberBright = MainZoneBrushes[ThemeSlotId.AmberBright];
                BrushAmberDim = MainZoneBrushes[ThemeSlotId.AmberDim];
                BrushAmberFlashFill = MainZoneBrushes[ThemeSlotId.AmberFlashFill];
                BrushBannerAmberTintBg = MainZoneBrushes[ThemeSlotId.BannerAmberTintBg];
                BrushFlashDarkText = MainZoneBrushes[ThemeSlotId.FlashDarkText];
                BrushCyan = MainZoneBrushes[ThemeSlotId.Cyan];
                BrushCyanDim = MainZoneBrushes[ThemeSlotId.CyanDim];

                BrushSlateGrey = MainZoneBrushes[ThemeSlotId.SlateGrey];
                BrushSlateGreyBright = MainZoneBrushes[ThemeSlotId.SlateGreyBright];
                BrushSlateGreyBorder = MainZoneBrushes[ThemeSlotId.SlateGreyBorder];
                BrushSlateGreyDim = MainZoneBrushes[ThemeSlotId.SlateGreyDim];

                BrushGentleOrange = MainZoneBrushes[ThemeSlotId.GentleOrange];
                BrushGentleOrangeSoft = MainZoneBrushes[ThemeSlotId.GentleOrangeSoft];
                BrushGentleOrangeDim = MainZoneBrushes[ThemeSlotId.GentleOrangeDim];
            }
        }

        public static SolidColorBrush MapBrushForZone(Brush currentBrush, BrightnessZone zone)
        {
            if (currentBrush == null) return null;
            lock (PaletteSync)
            {
                ThemeSlotId slot;
                if (!BrushToSlot.TryGetValue(currentBrush, out slot))
                {
                    return null;
                }
                if (zone == BrightnessZone.TopBanner)
                {
                    return TopZoneBrushes[slot];
                }
                if (zone == BrightnessZone.MinimizedBanner)
                {
                    return MinBannerZoneBrushes[slot];
                }
                return MainZoneBrushes[slot];
            }
        }

        public static void ApplyZoneBrushes(DependencyObject root, BrightnessZone zone, DependencyObject skipSubtreeA = null, DependencyObject skipSubtreeB = null)
        {
            if (root == null) return;
            HashSet<DependencyObject> visited = new HashSet<DependencyObject>();
            ApplyZoneBrushesRecursive(root, zone, skipSubtreeA, skipSubtreeB, visited);
        }

        private static void UpdateBrushPropertyIfSlotMapped(DependencyObject node, DependencyProperty dp, BrightnessZone zone)
        {
            if (node == null || dp == null) return;
            if (BindingOperations.IsDataBound(node, dp))
            {
                BindingExpression be = BindingOperations.GetBindingExpression(node, dp);
                if (be != null)
                {
                    try { be.UpdateTarget(); } catch { }
                }
                return;
            }
            ValueSource vs = DependencyPropertyHelper.GetValueSource(node, dp);
            if (vs.BaseValueSource != BaseValueSource.Local)
            {
                return;
            }
            Brush cur = node.GetValue(dp) as Brush;
            if (cur == null) return;
            SolidColorBrush mapped = MapBrushForZone(cur, zone);
            if (mapped != null && !ReferenceEquals(cur, mapped))
            {
                node.SetValue(dp, mapped);
            }
        }

        private static void ApplyZoneBrushesRecursive(
            DependencyObject node,
            BrightnessZone zone,
            DependencyObject skipA,
            DependencyObject skipB,
            HashSet<DependencyObject> visited)
        {
            if (node == null) return;
            if (ReferenceEquals(node, skipA) || ReferenceEquals(node, skipB)) return;
            if (!visited.Add(node)) return;

            Border bd = node as Border;
            if (bd != null)
            {
                UpdateBrushPropertyIfSlotMapped(bd, Border.BackgroundProperty, zone);
                UpdateBrushPropertyIfSlotMapped(bd, Border.BorderBrushProperty, zone);
            }

            Panel pnl = node as Panel;
            if (pnl != null)
            {
                UpdateBrushPropertyIfSlotMapped(pnl, Panel.BackgroundProperty, zone);
            }

            TextBlock tb = node as TextBlock;
            if (tb != null)
            {
                UpdateBrushPropertyIfSlotMapped(tb, TextBlock.ForegroundProperty, zone);
                UpdateBrushPropertyIfSlotMapped(tb, TextBlock.BackgroundProperty, zone);
            }

            Shape shp = node as Shape;
            if (shp != null)
            {
                UpdateBrushPropertyIfSlotMapped(shp, Shape.FillProperty, zone);
                UpdateBrushPropertyIfSlotMapped(shp, Shape.StrokeProperty, zone);
            }

            Control ctrl = node as Control;
            if (ctrl != null)
            {
                UpdateBrushPropertyIfSlotMapped(ctrl, Control.ForegroundProperty, zone);
                UpdateBrushPropertyIfSlotMapped(ctrl, Control.BackgroundProperty, zone);
                UpdateBrushPropertyIfSlotMapped(ctrl, Control.BorderBrushProperty, zone);
            }

            DataGrid dg = node as DataGrid;
            if (dg != null)
            {
                StyleDarkDataGrid(dg);
                try { dg.Items.Refresh(); } catch { }
            }

            foreach (object childObj in LogicalTreeHelper.GetChildren(node))
            {
                DependencyObject logicalChild = childObj as DependencyObject;
                if (logicalChild != null)
                {
                    ApplyZoneBrushesRecursive(logicalChild, zone, skipA, skipB, visited);
                }
            }

            Visual vis = node as Visual;
            if (vis != null)
            {
                int vCount = VisualTreeHelper.GetChildrenCount(node);
                for (int i = 0; i < vCount; i++)
                {
                    DependencyObject vChild = VisualTreeHelper.GetChild(node, i);
                    if (vChild != null)
                    {
                        ApplyZoneBrushesRecursive(vChild, zone, skipA, skipB, visited);
                    }
                }
            }
        }

        /// <summary>
        /// Safe range clamping: guarantees maxVal >= minVal before clamping.
        /// </summary>
        public static double ClampSafe(double val, double minVal, double maxVal)
        {
            double hi = maxVal >= minVal ? maxVal : minVal;
            if (val < minVal) return minVal;
            if (val > hi) return hi;
            return val;
        }

        public static TextBlock MakeSingleLineText(string text, double fontSize, FontWeight weight, Brush fg, FontFamily family)
        {
            return new TextBlock
            {
                Text = text ?? "",
                FontSize = fontSize,
                FontWeight = weight,
                Foreground = fg,
                FontFamily = family ?? FontUi,
                TextWrapping = TextWrapping.NoWrap,
                TextTrimming = TextTrimming.CharacterEllipsis,
                VerticalAlignment = VerticalAlignment.Center
            };
        }

        public static Button MakeTacticalButton(string label, Brush accentFg, Brush bgBrush, Brush borderBrush, Thickness padding)
        {
            Button btn = new Button
            {
                Content = label ?? "",
                Cursor = System.Windows.Input.Cursors.Hand,
                Foreground = accentFg ?? BrushTextPrimary,
                Background = Brushes.Transparent,
                BorderBrush = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                FontSize = 11.2,
                FontWeight = FontWeights.SemiBold,
                Padding = padding,
                MinHeight = 23,
                VerticalAlignment = VerticalAlignment.Center
            };

            FrameworkElementFactory borderFactory = new FrameworkElementFactory(typeof(Border));
            borderFactory.Name = "Bd";
            borderFactory.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            borderFactory.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            borderFactory.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            borderFactory.SetValue(Border.CornerRadiusProperty, new CornerRadius(4));
            borderFactory.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));
            borderFactory.AppendChild(Build3dColoredTextGridFactory(HorizontalAlignment.Center));

            ControlTemplate tmpl = new ControlTemplate(typeof(Button));
            tmpl.VisualTree = borderFactory;

            Trigger hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hover.Setters.Add(new Setter(UIElement.OpacityProperty, 0.85, "Bd"));
            tmpl.Triggers.Add(hover);

            btn.Template = tmpl;
            return btn;
        }

        /// <summary>
        /// Creates a sleek clickable connection status pill button for the top header bar
        /// (dot + label + right-aligned tabular monospace count).
        /// </summary>
        public static Button MakeTopStatusPillButton(
            string label,
            string initCount,
            Brush dotBrush,
            Brush labelBrush,
            Brush bgBrush,
            Brush borderBrush,
            Brush hoverBorderBrush,
            out TextBlock countTextBlock)
        {
            return MakeTopStatusPillButton(
                label,
                initCount,
                dotBrush,
                labelBrush,
                bgBrush,
                borderBrush,
                hoverBorderBrush,
                11.6,
                out countTextBlock);
        }

        public static Button MakeTopStatusPillButton(
            string label,
            string initCount,
            Brush dotBrush,
            Brush labelBrush,
            Brush bgBrush,
            Brush borderBrush,
            Brush hoverBorderBrush,
            double countFontSize,
            out TextBlock countTextBlock)
        {
            TextBlock dotTb = new TextBlock
            {
                Text = "●",
                FontFamily = FontUi,
                FontSize = 8.5,
                Foreground = dotBrush ?? BrushEmerald,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 5, 1)
            };
            TextBlock lblTb = new TextBlock
            {
                Text = label ?? "",
                FontFamily = FontUi,
                FontSize = 11.0,
                FontWeight = FontWeights.SemiBold,
                Foreground = labelBrush ?? BrushTextPrimary,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 6, 0),
                TextWrapping = TextWrapping.NoWrap
            };
            countTextBlock = new TextBlock
            {
                Text = initCount ?? "0",
                FontFamily = FontMono,
                FontSize = countFontSize > 6.0 ? countFontSize : 11.6,
                FontWeight = FontWeights.Bold,
                Foreground = dotBrush ?? BrushEmerald,
                VerticalAlignment = VerticalAlignment.Center,
                TextAlignment = TextAlignment.Right,
                TextWrapping = TextWrapping.NoWrap
            };

            StackPanel sp = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Center
            };
            sp.Children.Add(dotTb);
            sp.Children.Add(lblTb);
            sp.Children.Add(countTextBlock);

            Button btn = new Button
            {
                Cursor = System.Windows.Input.Cursors.Hand,
                Content = sp,
                Foreground = labelBrush ?? BrushTextPrimary,
                Background = bgBrush ?? BrushCardBg,
                BorderBrush = borderBrush ?? BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(9, 3, 9, 3),
                MinHeight = 27,
                VerticalAlignment = VerticalAlignment.Center
            };

            FrameworkElementFactory borderFactory = new FrameworkElementFactory(typeof(Border));
            borderFactory.Name = "PillBd";
            borderFactory.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            borderFactory.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            borderFactory.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            borderFactory.SetValue(Border.CornerRadiusProperty, new CornerRadius(6));
            borderFactory.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));

            FrameworkElementFactory cpFactory = new FrameworkElementFactory(typeof(ContentPresenter));
            cpFactory.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            cpFactory.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            borderFactory.AppendChild(cpFactory);

            ControlTemplate tmpl = new ControlTemplate(typeof(Button));
            tmpl.VisualTree = borderFactory;

            Trigger hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hover.Setters.Add(new Setter(Border.BorderBrushProperty, hoverBorderBrush ?? dotBrush ?? BrushEmerald, "PillBd"));
            tmpl.Triggers.Add(hover);

            btn.Template = tmpl;
            return btn;
        }

        /// <summary>
        /// Creates a webpage / notebook style rounded-top folder tab button (`CornerRadius(8,8,0,0)`)
        /// with a crisp 3-sided colored tab outline and a fixed 3px bottom indicator slot (bold vivid
        /// accent when active, subtle recessed shelf line when inactive) for zero vertical/horizontal jump.
        /// </summary>
        private static readonly System.Windows.Media.Effects.DropShadowEffect Tab3dBevelShadowEffect = CreateFrozen3dTextShadow();

        private static System.Windows.Media.Effects.DropShadowEffect CreateFrozen3dTextShadow()
        {
            System.Windows.Media.Effects.DropShadowEffect fx = new System.Windows.Media.Effects.DropShadowEffect
            {
                Color = Color.FromRgb(0, 0, 0),
                Direction = 315,
                ShadowDepth = 1.45,
                BlurRadius = 1.25,
                Opacity = 0.94
            };
            fx.Freeze();
            return fx;
        }

        private static FrameworkElementFactory Build3dColoredTextGridFactory(HorizontalAlignment horizAlign)
        {
            return Build3dColoredTextGridFactory(horizAlign, false);
        }

        private static FrameworkElementFactory Build3dColoredTextGridFactory(HorizontalAlignment horizAlign, bool bindHorizontalContentAlignment)
        {
            FrameworkElementFactory textStackGrid = new FrameworkElementFactory(typeof(Grid));
            textStackGrid.Name = "DeckTabTextStack";
            if (bindHorizontalContentAlignment)
            {
                textStackGrid.SetValue(FrameworkElement.HorizontalAlignmentProperty, new TemplateBindingExtension(Control.HorizontalContentAlignmentProperty));
                textStackGrid.SetValue(FrameworkElement.VerticalAlignmentProperty, new TemplateBindingExtension(Control.VerticalContentAlignmentProperty));
            }
            else
            {
                textStackGrid.SetValue(FrameworkElement.HorizontalAlignmentProperty, horizAlign);
                textStackGrid.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            }

            // Layer 1: Deep 3D extruded bevel base (+1.3px, +1.5px)
            SolidColorBrush deepExtrudeBrush = new SolidColorBrush(Color.FromArgb(242, 1, 3, 9));
            deepExtrudeBrush.Freeze();
            FrameworkElementFactory shadowTxt = new FrameworkElementFactory(typeof(TextBlock));
            shadowTxt.SetValue(TextBlock.TextProperty, new TemplateBindingExtension(ContentControl.ContentProperty));
            shadowTxt.SetValue(TextBlock.FontFamilyProperty, FontUi);
            shadowTxt.SetValue(TextBlock.FontSizeProperty, new TemplateBindingExtension(Control.FontSizeProperty));
            shadowTxt.SetValue(TextBlock.FontWeightProperty, new TemplateBindingExtension(Control.FontWeightProperty));
            shadowTxt.SetValue(TextBlock.ForegroundProperty, deepExtrudeBrush);
            shadowTxt.SetValue(FrameworkElement.MarginProperty, new Thickness(1.3, 1.5, -1.3, -1.5));
            shadowTxt.SetValue(UIElement.IsHitTestVisibleProperty, false);
            shadowTxt.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            shadowTxt.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);
            shadowTxt.SetValue(UIElement.EffectProperty, Tab3dBevelShadowEffect);
            textStackGrid.AppendChild(shadowTxt);

            // Layer 2: Subtle top-left specular bevel catchlight (-0.45px, -0.5px)
            SolidColorBrush rimHighlightBrush = new SolidColorBrush(Color.FromArgb(46, 255, 255, 255));
            rimHighlightBrush.Freeze();
            FrameworkElementFactory rimTxt = new FrameworkElementFactory(typeof(TextBlock));
            rimTxt.SetValue(TextBlock.TextProperty, new TemplateBindingExtension(ContentControl.ContentProperty));
            rimTxt.SetValue(TextBlock.FontFamilyProperty, FontUi);
            rimTxt.SetValue(TextBlock.FontSizeProperty, new TemplateBindingExtension(Control.FontSizeProperty));
            rimTxt.SetValue(TextBlock.FontWeightProperty, new TemplateBindingExtension(Control.FontWeightProperty));
            rimTxt.SetValue(TextBlock.ForegroundProperty, rimHighlightBrush);
            rimTxt.SetValue(FrameworkElement.MarginProperty, new Thickness(-0.45, -0.5, 0.45, 0.5));
            rimTxt.SetValue(UIElement.IsHitTestVisibleProperty, false);
            rimTxt.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            rimTxt.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);
            textStackGrid.AppendChild(rimTxt);

            // Layer 3: Crisp primary colored glyph face
            FrameworkElementFactory textFactory = new FrameworkElementFactory(typeof(TextBlock));
            textFactory.Name = "DeckTabTxt";
            textFactory.SetValue(TextBlock.TextProperty, new TemplateBindingExtension(ContentControl.ContentProperty));
            textFactory.SetValue(TextBlock.FontFamilyProperty, FontUi);
            textFactory.SetValue(TextBlock.FontSizeProperty, new TemplateBindingExtension(Control.FontSizeProperty));
            textFactory.SetValue(TextBlock.FontWeightProperty, new TemplateBindingExtension(Control.FontWeightProperty));
            textFactory.SetValue(TextBlock.ForegroundProperty, new TemplateBindingExtension(Control.ForegroundProperty));
            textFactory.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            textFactory.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);
            textFactory.SetValue(TextOptions.TextFormattingModeProperty, TextFormattingMode.Ideal);
            textStackGrid.AppendChild(textFactory);

            return textStackGrid;
        }

        public static Button MakeCardDeckTabButton(string label, Brush accentFg, Brush bgBrush, Brush borderBrush, Thickness padding)
        {
            Button btn = new Button
            {
                Cursor = System.Windows.Input.Cursors.Hand,
                Content = label ?? "",
                Tag = "inactive",
                Foreground = accentFg ?? BrushTextPrimary,
                Background = Brushes.Transparent,
                BorderBrush = Brushes.Transparent,
                BorderThickness = new Thickness(1.4, 1.6, 1.4, 0),
                FontSize = 11.6,
                FontWeight = FontWeights.SemiBold,
                Padding = new Thickness(8.5, 5, 8.5, 5),
                MinHeight = 31,
                Margin = new Thickness(1, 3, 2, 0),
                VerticalAlignment = VerticalAlignment.Bottom
            };
            SurfaceThemePalette.SetTabBottomIndicatorBrush(btn, Brushes.Transparent);

            FrameworkElementFactory borderFactory = new FrameworkElementFactory(typeof(Border));
            borderFactory.Name = "DeckTabBd";
            borderFactory.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            borderFactory.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            borderFactory.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            borderFactory.SetValue(Border.CornerRadiusProperty, new CornerRadius(6, 6, 0, 0));
            borderFactory.SetValue(UIElement.SnapsToDevicePixelsProperty, true);

            FrameworkElementFactory innerGrid = new FrameworkElementFactory(typeof(Grid));
            FrameworkElementFactory row0 = new FrameworkElementFactory(typeof(RowDefinition));
            row0.SetValue(RowDefinition.HeightProperty, new GridLength(1, GridUnitType.Star));
            innerGrid.AppendChild(row0);
            FrameworkElementFactory row1 = new FrameworkElementFactory(typeof(RowDefinition));
            row1.SetValue(RowDefinition.HeightProperty, GridLength.Auto);
            innerGrid.AppendChild(row1);

            FrameworkElementFactory padBorder = new FrameworkElementFactory(typeof(Border));
            padBorder.SetValue(Grid.RowProperty, 0);
            padBorder.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));
            padBorder.AppendChild(Build3dColoredTextGridFactory(HorizontalAlignment.Center));
            innerGrid.AppendChild(padBorder);

            FrameworkElementFactory bottomBar = new FrameworkElementFactory(typeof(Border));
            bottomBar.Name = "DeckTabBottomBar";
            bottomBar.SetValue(Grid.RowProperty, 1);
            bottomBar.SetValue(FrameworkElement.HeightProperty, 2.5);
            Binding bottomBrushBind = new Binding
            {
                Path = new PropertyPath(SurfaceThemePalette.TabBottomIndicatorBrushProperty),
                RelativeSource = new RelativeSource(RelativeSourceMode.TemplatedParent)
            };
            bottomBar.SetBinding(Border.BackgroundProperty, bottomBrushBind);
            innerGrid.AppendChild(bottomBar);

            borderFactory.AppendChild(innerGrid);

            ControlTemplate tmpl = new ControlTemplate(typeof(Button));
            tmpl.VisualTree = borderFactory;

            MultiTrigger inactiveHover = new MultiTrigger();
            inactiveHover.Conditions.Add(new Condition(UIElement.IsMouseOverProperty, true));
            inactiveHover.Conditions.Add(new Condition(FrameworkElement.TagProperty, "inactive"));
            inactiveHover.Setters.Add(new Setter(TextBlock.ForegroundProperty, BrushSoftWhite, "DeckTabTxt"));
            tmpl.Triggers.Add(inactiveHover);

            btn.Template = tmpl;
            return btn;
        }

        public static Button MakeLeftVerticalDeckTabButton(string label, Brush accentFg, Brush bgBrush, Brush borderBrush, Thickness padding)
        {
            Button btn = new Button
            {
                Cursor = System.Windows.Input.Cursors.Hand,
                Content = label ?? "",
                Tag = "inactive",
                Foreground = accentFg ?? BrushTextPrimary,
                Background = Brushes.Transparent,
                BorderBrush = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                FontSize = 13.5,
                FontWeight = FontWeights.SemiBold,
                Padding = new Thickness(9, 5.5, 9, 5.5),
                MinHeight = 32,
                Margin = new Thickness(0, 0, 0, 4),
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Left
            };
            SurfaceThemePalette.SetTabBottomIndicatorBrush(btn, Brushes.Transparent);
            SurfaceThemePalette.SetLeftTabUnderlineBrush(btn, Brushes.Transparent);
            SurfaceThemePalette.SetLeftTabBarWidth(btn, 4.0);
            SurfaceThemePalette.SetLeftTabCornerRadius(btn, new CornerRadius(5));

            FrameworkElementFactory borderFactory = new FrameworkElementFactory(typeof(Border));
            borderFactory.Name = "DeckTabBd";
            borderFactory.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            borderFactory.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            borderFactory.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            Binding cornerBind = new Binding
            {
                Path = new PropertyPath(SurfaceThemePalette.LeftTabCornerRadiusProperty),
                RelativeSource = new RelativeSource(RelativeSourceMode.TemplatedParent)
            };
            borderFactory.SetBinding(Border.CornerRadiusProperty, cornerBind);
            borderFactory.SetValue(UIElement.SnapsToDevicePixelsProperty, true);

            FrameworkElementFactory innerGrid = new FrameworkElementFactory(typeof(Grid));
            FrameworkElementFactory col0 = new FrameworkElementFactory(typeof(ColumnDefinition));
            col0.SetValue(ColumnDefinition.WidthProperty, GridLength.Auto);
            innerGrid.AppendChild(col0);
            FrameworkElementFactory col1 = new FrameworkElementFactory(typeof(ColumnDefinition));
            col1.SetValue(ColumnDefinition.WidthProperty, new GridLength(1, GridUnitType.Star));
            innerGrid.AppendChild(col1);
            FrameworkElementFactory col2 = new FrameworkElementFactory(typeof(ColumnDefinition));
            col2.SetValue(ColumnDefinition.WidthProperty, GridLength.Auto);
            innerGrid.AppendChild(col2);

            FrameworkElementFactory row0 = new FrameworkElementFactory(typeof(RowDefinition));
            row0.SetValue(RowDefinition.HeightProperty, new GridLength(1, GridUnitType.Star));
            innerGrid.AppendChild(row0);
            FrameworkElementFactory row1 = new FrameworkElementFactory(typeof(RowDefinition));
            row1.SetValue(RowDefinition.HeightProperty, GridLength.Auto);
            innerGrid.AppendChild(row1);

            FrameworkElementFactory leftBar = new FrameworkElementFactory(typeof(Border));
            leftBar.Name = "DeckTabLeftBar";
            leftBar.SetValue(Grid.ColumnProperty, 0);
            leftBar.SetValue(Grid.RowSpanProperty, 2);
            Binding barWidthBind = new Binding
            {
                Path = new PropertyPath(SurfaceThemePalette.LeftTabBarWidthProperty),
                RelativeSource = new RelativeSource(RelativeSourceMode.TemplatedParent)
            };
            leftBar.SetBinding(FrameworkElement.WidthProperty, barWidthBind);
            leftBar.SetValue(Border.CornerRadiusProperty, new CornerRadius(2));
            leftBar.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 3, 0, 3));
            Binding leftBrushBind = new Binding
            {
                Path = new PropertyPath(SurfaceThemePalette.TabBottomIndicatorBrushProperty),
                RelativeSource = new RelativeSource(RelativeSourceMode.TemplatedParent)
            };
            leftBar.SetBinding(Border.BackgroundProperty, leftBrushBind);
            innerGrid.AppendChild(leftBar);

            FrameworkElementFactory padBorder = new FrameworkElementFactory(typeof(Border));
            padBorder.SetValue(Grid.ColumnProperty, 1);
            padBorder.SetValue(Grid.RowProperty, 0);
            padBorder.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));

            FrameworkElementFactory contentMux = new FrameworkElementFactory(typeof(Grid));
            contentMux.AppendChild(Build3dColoredTextGridFactory(HorizontalAlignment.Left, true));

            FrameworkElementFactory distHost = new FrameworkElementFactory(typeof(ContentControl));
            distHost.Name = "DeckTabDistributeHost";
            distHost.SetValue(UIElement.VisibilityProperty, Visibility.Collapsed);
            distHost.SetValue(UIElement.IsHitTestVisibleProperty, false);
            distHost.SetValue(Control.FocusableProperty, false);
            distHost.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Stretch);
            distHost.SetValue(FrameworkElement.VerticalAlignmentProperty, new TemplateBindingExtension(Control.VerticalContentAlignmentProperty));
            Binding distContentBind = new Binding
            {
                Path = new PropertyPath(SurfaceThemePalette.DistributedHorizontalVisualProperty),
                RelativeSource = new RelativeSource(RelativeSourceMode.TemplatedParent)
            };
            distHost.SetBinding(ContentControl.ContentProperty, distContentBind);
            contentMux.AppendChild(distHost);

            padBorder.AppendChild(contentMux);
            innerGrid.AppendChild(padBorder);

            // Zero-shift bottom underline row (2.2 px height, Transparent when inactive or disabled so height never shifts!)
            FrameworkElementFactory bottomLine = new FrameworkElementFactory(typeof(Border));
            bottomLine.Name = "DeckTabBottomLine";
            bottomLine.SetValue(Grid.ColumnProperty, 1);
            bottomLine.SetValue(Grid.RowProperty, 1);
            bottomLine.SetValue(FrameworkElement.HeightProperty, 2.2);
            bottomLine.SetValue(FrameworkElement.MarginProperty, new Thickness(3, 0, 3, 1));
            bottomLine.SetValue(Border.CornerRadiusProperty, new CornerRadius(1));
            Binding bottomLineBind = new Binding
            {
                Path = new PropertyPath(SurfaceThemePalette.LeftTabUnderlineBrushProperty),
                RelativeSource = new RelativeSource(RelativeSourceMode.TemplatedParent)
            };
            bottomLine.SetBinding(Border.BackgroundProperty, bottomLineBind);
            innerGrid.AppendChild(bottomLine);

            // Symmetric right-side active bar when sidebar is switched to Right Dock mode
            FrameworkElementFactory rightBar = new FrameworkElementFactory(typeof(Border));
            rightBar.Name = "DeckTabRightBar";
            rightBar.SetValue(Grid.ColumnProperty, 2);
            rightBar.SetValue(Grid.RowSpanProperty, 2);
            Binding rightBarWidthBind = new Binding
            {
                Path = new PropertyPath(SurfaceThemePalette.RightTabBarWidthProperty),
                RelativeSource = new RelativeSource(RelativeSourceMode.TemplatedParent)
            };
            rightBar.SetBinding(FrameworkElement.WidthProperty, rightBarWidthBind);
            rightBar.SetValue(Border.CornerRadiusProperty, new CornerRadius(2));
            rightBar.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 3, 0, 3));
            rightBar.SetBinding(Border.BackgroundProperty, leftBrushBind);
            innerGrid.AppendChild(rightBar);

            borderFactory.AppendChild(innerGrid);

            ControlTemplate tmpl = new ControlTemplate(typeof(Button));
            tmpl.VisualTree = borderFactory;

            Trigger distributeHorizTrig = new Trigger
            {
                Property = SurfaceThemePalette.IsHorizontalDistributedProperty,
                Value = true
            };
            distributeHorizTrig.Setters.Add(new Setter(UIElement.VisibilityProperty, Visibility.Collapsed, "DeckTabTextStack"));
            distributeHorizTrig.Setters.Add(new Setter(UIElement.VisibilityProperty, Visibility.Visible, "DeckTabDistributeHost"));
            tmpl.Triggers.Add(distributeHorizTrig);

            MultiTrigger inactiveHover = new MultiTrigger();
            inactiveHover.Conditions.Add(new Condition(UIElement.IsMouseOverProperty, true));
            inactiveHover.Conditions.Add(new Condition(FrameworkElement.TagProperty, "inactive"));
            inactiveHover.Setters.Add(new Setter(TextBlock.ForegroundProperty, BrushSoftWhite, "DeckTabTxt"));
            tmpl.Triggers.Add(inactiveHover);

            btn.Template = tmpl;
            return btn;
        }

        /// <summary>
        /// StackPanel-compatible vertical sidebar section panel supporting Top, Middle, Bottom,
        /// and Distribute Vertically ("distribute_v") button arrangement when extra vertical space is allocated.
        /// </summary>
        public sealed class SidebarSectionStackPanel : StackPanel
        {
            private string _verticalMode = "middle";

            public string VerticalMode
            {
                get { return _verticalMode; }
                set
                {
                    string norm = (value ?? "middle").Trim().ToLowerInvariant();
                    if (norm != "top" && norm != "middle" && norm != "bottom" && norm != "distribute_v")
                    {
                        norm = "middle";
                    }
                    if (!string.Equals(_verticalMode, norm, StringComparison.Ordinal))
                    {
                        _verticalMode = norm;
                        InvalidateMeasure();
                        InvalidateArrange();
                    }
                }
            }

            public int CountVisibleChildren()
            {
                int vis = 0;
                for (int i = 0; i < InternalChildren.Count; i++)
                {
                    UIElement ch = InternalChildren[i];
                    if (ch != null && ch.Visibility == Visibility.Visible) vis++;
                }
                return vis;
            }

            protected override Size ArrangeOverride(Size arrangeSize)
            {
                int count = InternalChildren.Count;
                int visCount = 0;
                double naturalH = 0.0;
                for (int i = 0; i < count; i++)
                {
                    UIElement ch = InternalChildren[i];
                    if (ch == null || ch.Visibility != Visibility.Visible) continue;
                    visCount++;
                    naturalH += ch.DesiredSize.Height;
                }

                if (visCount == 0 || arrangeSize.Height <= naturalH + 1.0)
                {
                    return base.ArrangeOverride(arrangeSize);
                }

                double extra = Math.Max(0.0, arrangeSize.Height - naturalH);
                double curY = 0.0;
                double extraGap = 0.0;

                if (_verticalMode == "distribute_v")
                {
                    if (visCount > 1)
                    {
                        extraGap = extra / (visCount - 1);
                        curY = 0.0;
                    }
                    else
                    {
                        curY = extra * 0.5;
                    }
                }
                else if (_verticalMode == "bottom")
                {
                    curY = extra;
                }
                else if (_verticalMode == "middle")
                {
                    curY = extra * 0.5;
                }
                else
                {
                    curY = 0.0;
                }

                int seenVis = 0;
                for (int i = 0; i < count; i++)
                {
                    UIElement ch = InternalChildren[i];
                    if (ch == null) continue;
                    if (ch.Visibility != Visibility.Visible)
                    {
                        ch.Arrange(new Rect(0, curY, arrangeSize.Width, 0));
                        continue;
                    }
                    double h = ch.DesiredSize.Height;
                    ch.Arrange(new Rect(0, Math.Round(curY), arrangeSize.Width, h));
                    seenVis++;
                    curY += h + (seenVis < visCount ? extraGap : 0.0);
                }
                return arrangeSize;
            }
        }

        /// <summary>
        /// Deterministic 3-Section Sidebar Layout Panel ([0]=Top Section, [1]=Divider 1, [2]=Middle Section, [3]=Divider 2, [4]=Bottom Section).
        /// Gives each of the 3 sections its own independent vertical space between stationary divider lines so aligning any section
        /// (Top, Middle, Bottom, or Distribute Vertically) moves ONLY that section's buttons within its own section space!
        /// </summary>
        public sealed class SidebarThreeSectionPanel : Panel
        {
            private double _viewportMinHeight;

            public double ViewportMinHeight
            {
                get { return _viewportMinHeight; }
                set
                {
                    double clean = (double.IsNaN(value) || double.IsInfinity(value) || value < 0.0) ? 0.0 : value;
                    if (Math.Abs(_viewportMinHeight - clean) > 0.5)
                    {
                        _viewportMinHeight = clean;
                        InvalidateMeasure();
                        InvalidateArrange();
                    }
                }
            }

            protected override Size MeasureOverride(Size availableSize)
            {
                double maxW = 0.0;
                double natH = 0.0;
                Size childConstraint = new Size(availableSize.Width, double.PositiveInfinity);
                for (int i = 0; i < InternalChildren.Count; i++)
                {
                    UIElement ch = InternalChildren[i];
                    if (ch == null) continue;
                    ch.Measure(childConstraint);
                    if (ch.DesiredSize.Width > maxW) maxW = ch.DesiredSize.Width;
                    natH += ch.DesiredSize.Height;
                }

                double floorH = _viewportMinHeight;
                if (!double.IsInfinity(availableSize.Height) && !double.IsNaN(availableSize.Height) && availableSize.Height > floorH)
                {
                    floorH = availableSize.Height;
                }
                double finalW = (!double.IsInfinity(availableSize.Width) && !double.IsNaN(availableSize.Width))
                    ? Math.Max(maxW, availableSize.Width)
                    : maxW;
                return new Size(finalW, Math.Max(natH, floorH));
            }

            protected override Size ArrangeOverride(Size finalSize)
            {
                if (InternalChildren.Count < 5)
                {
                    double yFallback = 0.0;
                    for (int i = 0; i < InternalChildren.Count; i++)
                    {
                        UIElement ch = InternalChildren[i];
                        if (ch == null) continue;
                        double chH = ch.DesiredSize.Height;
                        ch.Arrange(new Rect(0.0, yFallback, finalSize.Width, chH));
                        yFallback += chH;
                    }
                    return finalSize;
                }

                double d0 = InternalChildren[0].DesiredSize.Height;
                double s01 = InternalChildren[1].DesiredSize.Height;
                double d1 = InternalChildren[2].DesiredSize.Height;
                double s12 = InternalChildren[3].DesiredSize.Height;
                double d2 = InternalChildren[4].DesiredSize.Height;

                double natTotal = d0 + s01 + d1 + s12 + d2;
                double extra = Math.Max(0.0, finalSize.Height - natTotal);

                // Fixed section shares (22% Top, 56% Middle, 22% Bottom) so dividers never shift when alignment changes!
                double h0 = d0 + Math.Round(extra * 0.22);
                double h1 = d1 + Math.Round(extra * 0.56);
                double h2 = Math.Max(d2, finalSize.Height - (h0 + s01 + h1 + s12));

                double y = 0.0;
                InternalChildren[0].Arrange(new Rect(0.0, y, finalSize.Width, h0));
                y += h0;
                InternalChildren[1].Arrange(new Rect(0.0, y, finalSize.Width, s01));
                y += s01;
                InternalChildren[2].Arrange(new Rect(0.0, y, finalSize.Width, h1));
                y += h1;
                InternalChildren[3].Arrange(new Rect(0.0, y, finalSize.Width, s12));
                y += s12;
                InternalChildren[4].Arrange(new Rect(0.0, y, finalSize.Width, h2));
                return finalSize;
            }
        }

        /// <summary>
        /// Creates a themed CheckBox rendered in gentle orange (or emerald/cyan for built-in defaults).
        /// </summary>
        public static CheckBox MakeColoredCheckBox(string label, Brush accentBrush, Brush accentDimBrush, Brush labelBrush)
        {
            CheckBox cb = new CheckBox
            {
                Content = label,
                Background = BrushInputBg,
                Foreground = labelBrush ?? BrushTextPrimary,
                FontFamily = FontUi,
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
                Cursor = System.Windows.Input.Cursors.Hand,
                Margin = new Thickness(0, 3, 16, 3),
                VerticalAlignment = VerticalAlignment.Center,
                VerticalContentAlignment = VerticalAlignment.Center
            };

            FrameworkElementFactory root = new FrameworkElementFactory(typeof(StackPanel));
            root.SetValue(StackPanel.OrientationProperty, Orientation.Horizontal);
            root.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);

            FrameworkElementFactory box = new FrameworkElementFactory(typeof(Border));
            box.Name = "ChkBox";
            box.SetValue(FrameworkElement.WidthProperty, 16.0);
            box.SetValue(FrameworkElement.HeightProperty, 16.0);
            box.SetValue(Border.CornerRadiusProperty, new CornerRadius(3.5));
            box.SetValue(Border.BorderThicknessProperty, new Thickness(1.4));
            box.SetValue(Border.BorderBrushProperty, accentBrush);
            box.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            box.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            box.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 7, 0));

            FrameworkElementFactory glyph = new FrameworkElementFactory(typeof(TextBlock));
            glyph.Name = "ChkMark";
            glyph.SetValue(TextBlock.TextProperty, "✓");
            glyph.SetValue(TextBlock.FontSizeProperty, 11.0);
            glyph.SetValue(TextBlock.FontWeightProperty, FontWeights.Bold);
            glyph.SetValue(TextBlock.ForegroundProperty, accentBrush);
            glyph.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            glyph.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            glyph.SetValue(UIElement.VisibilityProperty, Visibility.Collapsed);
            box.AppendChild(glyph);

            FrameworkElementFactory content = new FrameworkElementFactory(typeof(ContentPresenter));
            content.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);

            root.AppendChild(box);
            root.AppendChild(content);

            ControlTemplate ct = new ControlTemplate(typeof(CheckBox));
            ct.VisualTree = root;

            Trigger checkedTrig = new Trigger { Property = ToggleButton.IsCheckedProperty, Value = true };
            checkedTrig.Setters.Add(new Setter(UIElement.VisibilityProperty, Visibility.Visible, "ChkMark"));
            checkedTrig.Setters.Add(new Setter(Border.BackgroundProperty, accentDimBrush, "ChkBox"));
            checkedTrig.Setters.Add(new Setter(Border.BorderBrushProperty, accentBrush, "ChkBox"));
            ct.Triggers.Add(checkedTrig);

            Trigger uncheckedTrig = new Trigger { Property = ToggleButton.IsCheckedProperty, Value = false };
            uncheckedTrig.Setters.Add(new Setter(Border.OpacityProperty, 0.72, "ChkBox"));
            ct.Triggers.Add(uncheckedTrig);

            Trigger hoverTrig = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hoverTrig.Setters.Add(new Setter(Border.OpacityProperty, 1.0, "ChkBox"));
            ct.Triggers.Add(hoverTrig);

            cb.Template = ct;
            return cb;
        }

        public static ComboBox MakeDarkComboBox(bool isEditable, string tooltip)
        {
            ComboBox cb = new ComboBox
            {
                IsEditable = isEditable,
                Background = BrushInputBg,
                Foreground = BrushTextPrimary,
                BorderBrush = BrushBorder,
                BorderThickness = new Thickness(1),
                MinHeight = 26,
                Padding = new Thickness(6, 2, 6, 2),
                FontFamily = isEditable ? FontMono : FontUi,
                FontSize = 11.3,
                ToolTip = tooltip,
                VerticalContentAlignment = VerticalAlignment.Center
            };

            // Style dropdown items dark
            Style itemStyle = new Style(typeof(ComboBoxItem));
            itemStyle.Setters.Add(new Setter(Control.BackgroundProperty, BrushCardBg));
            itemStyle.Setters.Add(new Setter(Control.ForegroundProperty, BrushTextPrimary));
            itemStyle.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(0)));
            itemStyle.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(8, 4, 8, 4)));
            Trigger itemHover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            itemHover.Setters.Add(new Setter(Control.BackgroundProperty, BrushRowSelectBg));
            itemHover.Setters.Add(new Setter(Control.ForegroundProperty, BrushSoftWhite));
            itemStyle.Triggers.Add(itemHover);
            Trigger itemSel = new Trigger { Property = ListBoxItem.IsSelectedProperty, Value = true };
            itemSel.Setters.Add(new Setter(Control.BackgroundProperty, BrushEmeraldDim));
            itemSel.Setters.Add(new Setter(Control.ForegroundProperty, BrushEmerald));
            itemStyle.Triggers.Add(itemSel);
            cb.ItemContainerStyle = itemStyle;

            // Custom dark ControlTemplate for ComboBox so Aero2 never paints a white button face
            FrameworkElementFactory root = new FrameworkElementFactory(typeof(Grid));

            FrameworkElementFactory mainBd = new FrameworkElementFactory(typeof(Border));
            mainBd.Name = "MainBd";
            mainBd.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            mainBd.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            mainBd.SetValue(Border.BorderThicknessProperty, new Thickness(1));
            mainBd.SetValue(Border.CornerRadiusProperty, new CornerRadius(4));

            FrameworkElementFactory innerGrid = new FrameworkElementFactory(typeof(Grid));
            FrameworkElementFactory c0 = new FrameworkElementFactory(typeof(ColumnDefinition));
            c0.SetValue(ColumnDefinition.WidthProperty, new GridLength(1, GridUnitType.Star));
            innerGrid.AppendChild(c0);
            FrameworkElementFactory c1 = new FrameworkElementFactory(typeof(ColumnDefinition));
            c1.SetValue(ColumnDefinition.WidthProperty, new GridLength(24));
            innerGrid.AppendChild(c1);

            if (isEditable)
            {
                FrameworkElementFactory partEdit = new FrameworkElementFactory(typeof(TextBox));
                partEdit.Name = "PART_EditableTextBox";
                partEdit.SetValue(Grid.ColumnProperty, 0);
                partEdit.SetValue(TextBox.MaxLengthProperty, InputSecurityGuard.MaxFilterQueryLength);
                partEdit.SetValue(Control.BackgroundProperty, Brushes.Transparent);
                partEdit.SetValue(Control.ForegroundProperty, BrushTextPrimary);
                partEdit.SetValue(TextBoxBase.CaretBrushProperty, BrushCyan);
                partEdit.SetValue(Control.BorderThicknessProperty, new Thickness(0));
                partEdit.SetValue(Control.PaddingProperty, new Thickness(6, 2, 2, 2));
                partEdit.SetValue(Control.FontFamilyProperty, FontMono);
                partEdit.SetValue(Control.FontSizeProperty, 11.3);
                partEdit.SetValue(Control.VerticalContentAlignmentProperty, VerticalAlignment.Center);
                innerGrid.AppendChild(partEdit);
            }
            else
            {
                FrameworkElementFactory cp = new FrameworkElementFactory(typeof(ContentPresenter));
                cp.Name = "ContentSite";
                cp.SetValue(Grid.ColumnProperty, 0);
                cp.SetValue(ContentPresenter.IsHitTestVisibleProperty, false);
                cp.SetValue(ContentPresenter.ContentProperty, new TemplateBindingExtension(ComboBox.SelectionBoxItemProperty));
                cp.SetValue(ContentPresenter.ContentTemplateProperty, new TemplateBindingExtension(ComboBox.SelectionBoxItemTemplateProperty));
                cp.SetValue(FrameworkElement.MarginProperty, new Thickness(7, 2, 2, 2));
                cp.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
                innerGrid.AppendChild(cp);
            }

            FrameworkElementFactory dropToggle = new FrameworkElementFactory(typeof(ToggleButton));
            dropToggle.Name = "ToggleButton";
            dropToggle.SetValue(Grid.ColumnProperty, isEditable ? 1 : 0);
            if (!isEditable)
            {
                dropToggle.SetValue(Grid.ColumnSpanProperty, 2);
            }
            dropToggle.SetValue(Control.FocusableProperty, false);
            dropToggle.SetValue(ToggleButton.ClickModeProperty, ClickMode.Press);
            dropToggle.SetBinding(ToggleButton.IsCheckedProperty, new Binding("IsDropDownOpen")
            {
                Mode = BindingMode.TwoWay,
                RelativeSource = new RelativeSource(RelativeSourceMode.TemplatedParent)
            });

            FrameworkElementFactory toggleBd = new FrameworkElementFactory(typeof(Border));
            toggleBd.SetValue(Border.BackgroundProperty, Brushes.Transparent);
            FrameworkElementFactory arrowTxt = new FrameworkElementFactory(typeof(TextBlock));
            arrowTxt.SetValue(TextBlock.TextProperty, "▾");
            arrowTxt.SetValue(TextBlock.ForegroundProperty, BrushEmerald);
            arrowTxt.SetValue(TextBlock.FontSizeProperty, 11.0);
            arrowTxt.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Right);
            arrowTxt.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            arrowTxt.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 7, 0));
            toggleBd.AppendChild(arrowTxt);
            ControlTemplate toggleTmpl = new ControlTemplate(typeof(ToggleButton));
            toggleTmpl.VisualTree = toggleBd;
            dropToggle.SetValue(Control.TemplateProperty, toggleTmpl);
            innerGrid.AppendChild(dropToggle);

            mainBd.AppendChild(innerGrid);
            root.AppendChild(mainBd);

            FrameworkElementFactory popup = new FrameworkElementFactory(typeof(Popup));
            popup.Name = "Popup";
            popup.SetValue(Popup.PlacementProperty, PlacementMode.Bottom);
            popup.SetBinding(Popup.IsOpenProperty, new Binding("IsDropDownOpen")
            {
                RelativeSource = new RelativeSource(RelativeSourceMode.TemplatedParent)
            });
            popup.SetValue(Popup.AllowsTransparencyProperty, true);
            popup.SetValue(Control.FocusableProperty, false);
            popup.SetValue(Popup.PopupAnimationProperty, PopupAnimation.Slide);

            FrameworkElementFactory popBd = new FrameworkElementFactory(typeof(Border));
            popBd.SetValue(Border.BackgroundProperty, BrushCardBg);
            popBd.SetValue(Border.BorderBrushProperty, BrushBorderBright);
            popBd.SetValue(Border.BorderThicknessProperty, new Thickness(1));
            popBd.SetValue(Border.CornerRadiusProperty, new CornerRadius(4));
            popBd.SetBinding(FrameworkElement.MinWidthProperty, new Binding("ActualWidth")
            {
                RelativeSource = new RelativeSource(RelativeSourceMode.TemplatedParent)
            });
            popBd.SetValue(FrameworkElement.MaxHeightProperty, 260.0);

            FrameworkElementFactory sv = new FrameworkElementFactory(typeof(ScrollViewer));
            sv.SetValue(ScrollViewer.VerticalScrollBarVisibilityProperty, ScrollBarVisibility.Auto);
            FrameworkElementFactory itemsHost = new FrameworkElementFactory(typeof(StackPanel));
            itemsHost.SetValue(Panel.IsItemsHostProperty, true);
            itemsHost.SetValue(System.Windows.Input.KeyboardNavigation.DirectionalNavigationProperty, System.Windows.Input.KeyboardNavigationMode.Contained);
            sv.AppendChild(itemsHost);
            popBd.AppendChild(sv);
            popup.AppendChild(popBd);
            root.AppendChild(popup);

            ControlTemplate cbTmpl = new ControlTemplate(typeof(ComboBox));
            cbTmpl.VisualTree = root;
            Trigger hoverBd = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hoverBd.Setters.Add(new Setter(Border.BorderBrushProperty, BrushEmerald, "MainBd"));
            cbTmpl.Triggers.Add(hoverBd);
            cb.Template = cbTmpl;

            return cb;
        }

        private static readonly DependencyProperty GridCopyHooksAttachedProperty =
            DependencyProperty.RegisterAttached("GridCopyHooksAttached", typeof(bool), typeof(WidgetTheme), new PropertyMetadata(false));

        private static readonly DependencyProperty TablePersistenceKeyProperty =
            DependencyProperty.RegisterAttached("TablePersistenceKey", typeof(string), typeof(WidgetTheme), new PropertyMetadata(""));

        private static readonly DependencyProperty TableOriginalColWidthsProperty =
            DependencyProperty.RegisterAttached("TableOriginalColWidths", typeof(List<DataGridLength>), typeof(WidgetTheme), new PropertyMetadata(null));

        private static readonly DependencyProperty TableFallbackStarColIndexProperty =
            DependencyProperty.RegisterAttached("TableFallbackStarColIndex", typeof(int), typeof(WidgetTheme), new PropertyMetadata(-1));

        private static readonly DependencyProperty TableColumnHeaderHookedProperty =
            DependencyProperty.RegisterAttached("TableColumnHeaderHooked", typeof(bool), typeof(WidgetTheme), new PropertyMetadata(false));

        private static readonly DependencyProperty RowAutoSizerHookedProperty =
            DependencyProperty.RegisterAttached("RowAutoSizerHooked", typeof(bool), typeof(WidgetTheme), new PropertyMetadata(false));

        private static readonly DependencyProperty TableColumnSoftInitialMaxProperty =
            DependencyProperty.RegisterAttached("TableColumnSoftInitialMax", typeof(double), typeof(WidgetTheme), new PropertyMetadata(double.PositiveInfinity));

        private static readonly DependencyProperty TableInitialSoftCapsAppliedProperty =
            DependencyProperty.RegisterAttached("TableInitialSoftCapsApplied", typeof(bool), typeof(WidgetTheme), new PropertyMetadata(false));

        private static readonly DependencyProperty GridLastClickedColumnProperty =
            DependencyProperty.RegisterAttached("GridLastClickedColumn", typeof(DataGridColumn), typeof(WidgetTheme), new PropertyMetadata(null));

        private static readonly DependencyProperty GridCopyNoticeHandlerProperty =
            DependencyProperty.RegisterAttached("GridCopyNoticeHandler", typeof(Action<string>), typeof(WidgetTheme), new PropertyMetadata(null));

        public static void SetGridCopyNoticeHandler(DataGrid grid, Action<string> noticeHandler)
        {
            if (grid != null) grid.SetValue(GridCopyNoticeHandlerProperty, noticeHandler);
        }

        public static bool TrySetClipboardTextSafe(string text)
        {
            if (string.IsNullOrEmpty(text)) return false;
            for (int attempt = 0; attempt < 4; attempt++)
            {
                try
                {
                    Clipboard.SetDataObject(text, true);
                    return true;
                }
                catch
                {
                    System.Threading.Thread.Sleep(15);
                }
            }
            return false;
        }

        private static string ExtractColumnTextForItem(object item, DataGridColumn col)
        {
            if (item == null || col == null) return "";
            string propPath = null;

            DataGridBoundColumn boundCol = col as DataGridBoundColumn;
            if (boundCol != null)
            {
                Binding b = boundCol.Binding as Binding;
                if (b != null && b.Path != null) propPath = b.Path.Path;
            }
            if (string.IsNullOrEmpty(propPath))
            {
                Binding cb = col.ClipboardContentBinding as Binding;
                if (cb != null && cb.Path != null) propPath = cb.Path.Path;
            }
            if (string.IsNullOrEmpty(propPath))
            {
                propPath = col.SortMemberPath;
            }
            if (string.IsNullOrEmpty(propPath)) return "";

            try
            {
                System.Reflection.PropertyInfo pi = item.GetType().GetProperty(propPath);
                if (pi != null)
                {
                    object val = pi.GetValue(item, null);
                    return val != null ? val.ToString() : "";
                }
            }
            catch { }
            return "";
        }

        public static string FormatDataGridRowCopyText(DataGrid grid, object item)
        {
            if (grid == null || item == null) return "";
            List<string> parts = new List<string>(grid.Columns.Count);
            for (int i = 0; i < grid.Columns.Count; i++)
            {
                DataGridColumn col = grid.Columns[i];
                if (col == null || col.Visibility != Visibility.Visible) continue;
                string hdr = col.Header != null ? col.Header.ToString().Trim() : "";
                if (string.IsNullOrEmpty(hdr)) continue;
                string cellVal = ExtractColumnTextForItem(item, col);
                if (!string.IsNullOrEmpty(cellVal))
                {
                    parts.Add(cellVal.Replace("\r", " ").Replace("\n", " ").Trim());
                }
            }
            return string.Join("\t", parts.ToArray());
        }

        private static void AttachSingleClickHighlightAndCtrlCCopy(DataGrid grid)
        {
            if (grid == null || (bool)grid.GetValue(GridCopyHooksAttachedProperty)) return;
            grid.SetValue(GridCopyHooksAttachedProperty, true);

            grid.PreviewMouseLeftButtonDown += delegate(object sender, MouseButtonEventArgs e)
            {
                DependencyObject dep = e.OriginalSource as DependencyObject;
                while (dep != null && !(dep is DataGridCell) && !ReferenceEquals(dep, grid))
                {
                    dep = VisualTreeHelper.GetParent(dep);
                }
                DataGridCell cell = dep as DataGridCell;
                if (cell != null && cell.Column != null)
                {
                    grid.SetValue(GridLastClickedColumnProperty, cell.Column);
                }
            };

            grid.PreviewKeyDown += delegate(object sender, KeyEventArgs e)
            {
                if (e.Key == Key.C && (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control)
                {
                    object sel = grid.SelectedItem;
                    if (sel == null) return;

                    bool cellOnly = (Keyboard.Modifiers & ModifierKeys.Shift) == ModifierKeys.Shift;
                    DataGridColumn clickedCol = grid.GetValue(GridLastClickedColumnProperty) as DataGridColumn;
                    string textToCopy = null;
                    string summaryLabel = null;

                    if (cellOnly && clickedCol != null)
                    {
                        textToCopy = ExtractColumnTextForItem(sel, clickedCol);
                        summaryLabel = "Copied cell (" + (clickedCol.Header ?? "field") + "): " + textToCopy;
                    }
                    if (string.IsNullOrEmpty(textToCopy))
                    {
                        textToCopy = FormatDataGridRowCopyText(grid, sel);
                        summaryLabel = "Copied highlighted row to clipboard (Ctrl+Shift+C copies clicked cell only).";
                    }

                    if (!string.IsNullOrEmpty(textToCopy) && TrySetClipboardTextSafe(textToCopy))
                    {
                        e.Handled = true;
                        Action<string> notice = grid.GetValue(GridCopyNoticeHandlerProperty) as Action<string>;
                        if (notice != null) notice(summaryLabel);
                    }
                }
            };
        }

        public static DataGridTemplateColumn BuildEndpointWithWhoisColumn(
            string header,
            string displayBindingPath,
            string sortPath,
            string canWhoisBindingPath,
            double minWidth,
            double maxWidth,
            Action<object> onWhoisClicked)
        {
            FrameworkElementFactory gridFactory = new FrameworkElementFactory(typeof(Grid));
            gridFactory.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);

            FrameworkElementFactory colText = new FrameworkElementFactory(typeof(ColumnDefinition));
            colText.SetValue(ColumnDefinition.WidthProperty, new GridLength(1, GridUnitType.Star));
            gridFactory.AppendChild(colText);

            FrameworkElementFactory colBtn = new FrameworkElementFactory(typeof(ColumnDefinition));
            colBtn.SetValue(ColumnDefinition.WidthProperty, GridLength.Auto);
            gridFactory.AppendChild(colBtn);

            FrameworkElementFactory ipTxt = new FrameworkElementFactory(typeof(TextBlock));
            ipTxt.SetBinding(TextBlock.TextProperty, new Binding(displayBindingPath));
            ipTxt.SetBinding(FrameworkElement.ToolTipProperty, new Binding(displayBindingPath));
            ipTxt.SetValue(TextBlock.FontFamilyProperty, FontMono);
            ipTxt.SetValue(TextBlock.FontSizeProperty, 11.5);
            ipTxt.SetValue(TextBlock.TextWrappingProperty, TextWrapping.Wrap);
            ipTxt.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);
            ipTxt.SetValue(FrameworkElement.MaxHeightProperty, 140.0);
            ipTxt.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            ipTxt.SetValue(FrameworkElement.MarginProperty, new Thickness(6, 2, 5, 2));
            ipTxt.SetValue(Grid.ColumnProperty, 0);
            gridFactory.AppendChild(ipTxt);

            FrameworkElementFactory whoisBtn = new FrameworkElementFactory(typeof(Button));
            whoisBtn.SetValue(Grid.ColumnProperty, 1);
            whoisBtn.SetValue(FrameworkElement.CursorProperty, Cursors.Hand);
            whoisBtn.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            whoisBtn.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 4, 0));
            whoisBtn.SetValue(FrameworkElement.ToolTipProperty, "Look up this public IP directly on whois.com");
            whoisBtn.SetBinding(Control.ForegroundProperty, new Binding(canWhoisBindingPath) { Converter = WhoisCyanBrushConverter.Foreground });
            whoisBtn.SetBinding(Control.BorderBrushProperty, new Binding(canWhoisBindingPath) { Converter = WhoisCyanBrushConverter.Foreground });
            whoisBtn.SetBinding(Control.BackgroundProperty, new Binding(canWhoisBindingPath) { Converter = WhoisCyanBrushConverter.Background });
            whoisBtn.SetValue(Control.TemplateProperty, BuildInlineWhoisButtonTemplate());

            Binding visBind = new Binding(canWhoisBindingPath);
            visBind.Converter = new BooleanToVisibilityConverter();
            whoisBtn.SetBinding(UIElement.VisibilityProperty, visBind);

            whoisBtn.AddHandler(Control.PreviewMouseDoubleClickEvent, new MouseButtonEventHandler(delegate(object sender, MouseButtonEventArgs e)
            {
                e.Handled = true;
            }));
            whoisBtn.AddHandler(Button.ClickEvent, new RoutedEventHandler(delegate(object sender, RoutedEventArgs e)
            {
                e.Handled = true;
                Button b = sender as Button;
                if (b != null && b.DataContext != null && onWhoisClicked != null)
                {
                    onWhoisClicked(b.DataContext);
                }
            }));
            gridFactory.AppendChild(whoisBtn);

            DataTemplate dt = new DataTemplate();
            dt.VisualTree = gridFactory;

            DataGridTemplateColumn epCol = new DataGridTemplateColumn
            {
                Header = header,
                CellTemplate = dt,
                ClipboardContentBinding = new Binding(displayBindingPath),
                SortMemberPath = string.IsNullOrEmpty(sortPath) ? displayBindingPath : sortPath,
                CanUserSort = true,
                CanUserResize = true,
                Width = DataGridLength.Auto,
                MinWidth = minWidth,
                MaxWidth = double.PositiveInfinity
            };
            if (!double.IsInfinity(maxWidth) && maxWidth > minWidth)
            {
                epCol.SetValue(TableColumnSoftInitialMaxProperty, maxWidth);
            }
            return epCol;
        }

        private static ControlTemplate BuildInlineWhoisButtonTemplate()
        {
            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "WhoisBd";
            bd.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            bd.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            bd.SetValue(Border.BorderThicknessProperty, new Thickness(1));
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(4));
            bd.SetValue(Border.PaddingProperty, new Thickness(5, 1, 5, 1));

            FrameworkElementFactory txt = new FrameworkElementFactory(typeof(TextBlock));
            txt.SetValue(TextBlock.TextProperty, "WHOIS");
            txt.SetValue(TextBlock.FontFamilyProperty, FontUi);
            txt.SetValue(TextBlock.FontSizeProperty, 9.8);
            txt.SetValue(TextBlock.FontWeightProperty, FontWeights.Bold);
            txt.SetValue(TextBlock.ForegroundProperty, new TemplateBindingExtension(Control.ForegroundProperty));
            txt.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            txt.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            bd.AppendChild(txt);

            ControlTemplate ct = new ControlTemplate(typeof(Button));
            ct.VisualTree = bd;

            Trigger hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hover.Setters.Add(new Setter(Border.BorderBrushProperty, BrushSoftWhite, "WhoisBd"));
            ct.Triggers.Add(hover);
            return ct;
        }

        public static void StyleDarkDataGrid(DataGrid grid)
        {
            double appPx = UserDisplaySettings.Current.AppFontSize;
            grid.Background = BrushCardBg;
            grid.RowBackground = BrushCardBg;
            grid.AlternatingRowBackground = BrushRowAltBg;
            grid.Foreground = BrushTextPrimary;
            grid.BorderBrush = BrushBorder;
            grid.BorderThickness = new Thickness(1);
            grid.GridLinesVisibility = DataGridGridLinesVisibility.Horizontal;
            grid.HorizontalGridLinesBrush = BrushBorder;
            grid.HeadersVisibility = DataGridHeadersVisibility.Column;
            grid.AutoGenerateColumns = false;
            grid.IsReadOnly = true;
            grid.SelectionMode = DataGridSelectionMode.Single;
            grid.SelectionUnit = DataGridSelectionUnit.FullRow;
            grid.ClipboardCopyMode = DataGridClipboardCopyMode.ExcludeHeader;
            AttachSingleClickHighlightAndCtrlCCopy(grid);
            AttachInteractiveColumnAndRowAutoSizer(grid);
            grid.CanUserAddRows = false;
            grid.CanUserDeleteRows = false;
            grid.CanUserReorderColumns = false;
            grid.CanUserResizeRows = true;
            grid.CanUserResizeColumns = true;
            grid.CanUserSortColumns = true;
            grid.HorizontalScrollBarVisibility = ScrollBarVisibility.Auto;
            grid.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
            grid.RowHeaderWidth = 0;
            grid.RowHeight = double.NaN;
            grid.MinRowHeight = Math.Max(28.0, Math.Round(appPx * 2.5));
            grid.FontFamily = FontUi;
            grid.FontSize = appPx;
            VirtualizingPanel.SetIsVirtualizing(grid, true);
            VirtualizingPanel.SetVirtualizationMode(grid, VirtualizationMode.Recycling);

            grid.ColumnHeaderStyle = BuildSortableColumnHeaderStyle(Math.Round(appPx * 0.96, 1));

            Style cellStyle = new Style(typeof(DataGridCell));
            cellStyle.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(7, 3.5, 7, 3.5)));
            cellStyle.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(0)));
            cellStyle.Setters.Add(new Setter(Control.ForegroundProperty, BrushTextPrimary));
            Trigger selTrigger = new Trigger { Property = DataGridCell.IsSelectedProperty, Value = true };
            selTrigger.Setters.Add(new Setter(Control.BackgroundProperty, BrushRowSelectBg));
            selTrigger.Setters.Add(new Setter(Control.ForegroundProperty, BrushSoftWhite));
            cellStyle.Triggers.Add(selTrigger);
            grid.CellStyle = cellStyle;

            Style elementStyle = new Style(typeof(TextBlock));
            elementStyle.Setters.Add(new Setter(TextBlock.TextWrappingProperty, TextWrapping.Wrap));
            elementStyle.Setters.Add(new Setter(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis));
            elementStyle.Setters.Add(new Setter(FrameworkElement.MaxHeightProperty, 160.0));
            elementStyle.Setters.Add(new Setter(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center));
            elementStyle.Setters.Add(new Setter(TextBlock.PaddingProperty, new Thickness(7, 2.5, 7, 2.5)));
            grid.Resources[typeof(TextBlock)] = elementStyle;
        }

        private static void AttachInteractiveColumnAndRowAutoSizer(DataGrid grid)
        {
            if (grid == null || (bool)grid.GetValue(RowAutoSizerHookedProperty)) return;
            grid.SetValue(RowAutoSizerHookedProperty, true);

            DataGridRow activeResizeRow = null;
            double dragStartScreenY = 0.0;
            double dragStartRowHeight = 0.0;

            grid.Loaded += delegate
            {
                ApplyInitialColumnSoftCapsIfNeeded(grid);
            };

            // Double-clicking ANY column header divider (even Star or Template columns) auto-sizes that column's width cleanly!
            grid.PreviewMouseDoubleClick += delegate(object sender, MouseButtonEventArgs e)
            {
                DependencyObject dep = e.OriginalSource as DependencyObject;
                Thumb grip = null;
                DataGridColumnHeader hdr = null;
                DependencyObject cur = dep;
                while (cur != null && !ReferenceEquals(cur, grid))
                {
                    if (grip == null) grip = cur as Thumb;
                    if (hdr == null) hdr = cur as DataGridColumnHeader;
                    if (cur is DataGridRow) break;
                    cur = VisualTreeHelper.GetParent(cur);
                }
                if (grip != null && hdr != null && hdr.Column != null)
                {
                    DataGridColumn targetCol = hdr.Column;
                    if (string.Equals(grip.Name, "PART_LeftHeaderGripper", StringComparison.Ordinal))
                    {
                        int prevIdx = grid.Columns.IndexOf(targetCol) - 1;
                        while (prevIdx >= 0 && grid.Columns[prevIdx].Visibility != Visibility.Visible) prevIdx--;
                        if (prevIdx >= 0) targetCol = grid.Columns[prevIdx];
                    }
                    e.Handled = true;
                    AutoSizeTableColumnWidth(grid, targetCol);
                    return;
                }

                // Double-clicking the bottom 4px divider of any DataGridRow snaps that row back to automatic content height!
                DataGridRow hitRow = FindParentDataGridRow(dep, grid);
                if (hitRow != null)
                {
                    Point ptInRow = e.GetPosition(hitRow);
                    if (ptInRow.Y >= Math.Max(6.0, hitRow.ActualHeight - 4.5))
                    {
                        e.Handled = true;
                        activeResizeRow = null;
                        hitRow.Height = double.NaN;
                        grid.UpdateLayout();
                    }
                }
            };

            grid.PreviewMouseLeftButtonDown += delegate(object sender, MouseButtonEventArgs e)
            {
                if (e.ClickCount > 1) return;
                DependencyObject dep = e.OriginalSource as DependencyObject;
                if (IsHeaderOrInteractiveControl(dep, grid)) return;
                DataGridRow hitRow = FindParentDataGridRow(dep, grid);
                if (hitRow != null && hitRow.ActualHeight > 6.0)
                {
                    Point ptInRow = e.GetPosition(hitRow);
                    if (ptInRow.Y >= hitRow.ActualHeight - 4.0)
                    {
                        activeResizeRow = hitRow;
                        dragStartScreenY = e.GetPosition(grid).Y;
                        dragStartRowHeight = hitRow.ActualHeight;
                        grid.Cursor = System.Windows.Input.Cursors.SizeNS;
                        grid.CaptureMouse();
                        e.Handled = true;
                    }
                }
            };

            grid.PreviewMouseMove += delegate(object sender, MouseEventArgs e)
            {
                if (activeResizeRow != null)
                {
                    if (e.LeftButton != MouseButtonState.Pressed)
                    {
                        activeResizeRow = null;
                        if (grid.IsMouseCaptured) grid.ReleaseMouseCapture();
                        grid.Cursor = null;
                        return;
                    }
                    double dy = e.GetPosition(grid).Y - dragStartScreenY;
                    double minH = Math.Max(26.0, grid.MinRowHeight);
                    activeResizeRow.Height = ClampSafe(Math.Round(dragStartRowHeight + dy), minH, 420.0);
                    e.Handled = true;
                    return;
                }

                DependencyObject dep = e.OriginalSource as DependencyObject;
                if (IsHeaderOrInteractiveControl(dep, grid))
                {
                    if (grid.Cursor == System.Windows.Input.Cursors.SizeNS) grid.Cursor = null;
                    return;
                }
                DataGridRow hoverRow = FindParentDataGridRow(dep, grid);
                if (hoverRow != null && hoverRow.ActualHeight > 6.0)
                {
                    Point ptInRow = e.GetPosition(hoverRow);
                    if (ptInRow.Y >= hoverRow.ActualHeight - 4.0)
                    {
                        grid.Cursor = System.Windows.Input.Cursors.SizeNS;
                        return;
                    }
                }
                if (grid.Cursor == System.Windows.Input.Cursors.SizeNS)
                {
                    grid.Cursor = null;
                }
            };

            grid.PreviewMouseLeftButtonUp += delegate(object sender, MouseButtonEventArgs e)
            {
                if (activeResizeRow != null)
                {
                    activeResizeRow = null;
                    if (grid.IsMouseCaptured) grid.ReleaseMouseCapture();
                    grid.Cursor = null;
                    e.Handled = true;
                }
            };
        }

        private static bool IsHeaderOrInteractiveControl(DependencyObject source, DataGrid stopAt)
        {
            DependencyObject cur = source;
            while (cur != null && !ReferenceEquals(cur, stopAt))
            {
                if (cur is ButtonBase || cur is DataGridColumnHeader || cur is Thumb || cur is ScrollBar)
                {
                    return true;
                }
                cur = VisualTreeHelper.GetParent(cur);
            }
            return false;
        }

        private static DataGridRow FindParentDataGridRow(DependencyObject source, DataGrid stopAt)
        {
            DependencyObject cur = source;
            while (cur != null && !ReferenceEquals(cur, stopAt))
            {
                DataGridRow r = cur as DataGridRow;
                if (r != null) return r;
                cur = VisualTreeHelper.GetParent(cur);
            }
            return null;
        }

        private static void ApplyInitialColumnSoftCapsIfNeeded(DataGrid grid)
        {
            if (grid == null || (bool)grid.GetValue(TableInitialSoftCapsAppliedProperty)) return;
            if (grid.Columns.Count == 0 || grid.Items.Count == 0) return;
            grid.SetValue(TableInitialSoftCapsAppliedProperty, true);
            grid.UpdateLayout();
            for (int i = 0; i < grid.Columns.Count; i++)
            {
                DataGridColumn col = grid.Columns[i];
                if (col == null || col.Visibility != Visibility.Visible) continue;
                col.CanUserResize = true;
                col.MaxWidth = double.PositiveInfinity;
                double softMax = (double)col.GetValue(TableColumnSoftInitialMaxProperty);
                if (!double.IsInfinity(softMax) && softMax > col.MinWidth && col.ActualWidth > softMax + 2.0)
                {
                    col.Width = new DataGridLength(softMax);
                }
            }
        }

        public static void AutoSizeTableColumnWidth(DataGrid grid, DataGridColumn col)
        {
            if (grid == null || col == null) return;
            col.CanUserResize = true;
            col.MaxWidth = double.PositiveInfinity;

            double fs = grid.FontSize > 6.0 ? grid.FontSize : 12.0;
            double pixelsPerDip = 1.0;
            try { pixelsPerDip = VisualTreeHelper.GetDpi(grid).PixelsPerDip; } catch { pixelsPerDip = 1.0; }
            if (pixelsPerDip <= 0.0) pixelsPerDip = 1.0;
            Typeface tf = new Typeface(FontMono, FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal);
            string hdrStr = col.Header != null ? col.Header.ToString() : "";
            double maxNeededW = 36.0;
            if (!string.IsNullOrEmpty(hdrStr))
            {
                FormattedText hdrFt = new FormattedText(hdrStr, System.Globalization.CultureInfo.CurrentCulture, FlowDirection.LeftToRight, tf, fs, Brushes.White, pixelsPerDip);
                maxNeededW = Math.Max(maxNeededW, hdrFt.WidthIncludingTrailingWhitespace + 32.0);
            }

            // Measure realized cells unwrapped (including buttons/templates inside DataGridTemplateColumn)
            int maxScan = Math.Min(grid.Items.Count, 150);
            for (int r = 0; r < maxScan; r++)
            {
                object item = grid.Items[r];
                DataGridRow dgr = grid.ItemContainerGenerator.ContainerFromIndex(r) as DataGridRow;
                if (dgr != null)
                {
                    FrameworkElement cellContent = col.GetCellContent(dgr);
                    if (cellContent != null)
                    {
                        TextBlock tb = cellContent as TextBlock;
                        if (tb != null)
                        {
                            TextWrapping prevWrap = tb.TextWrapping;
                            tb.TextWrapping = TextWrapping.NoWrap;
                            tb.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                            maxNeededW = Math.Max(maxNeededW, tb.DesiredSize.Width + 18.0);
                            tb.TextWrapping = prevWrap;
                        }
                        else
                        {
                            cellContent.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                            maxNeededW = Math.Max(maxNeededW, cellContent.DesiredSize.Width + 22.0);
                        }
                    }
                }
                if (item != null)
                {
                    object clipObj = null;
                    try { clipObj = col.OnCopyingCellClipboardContent(item); } catch { }
                    string clipStr = clipObj != null ? clipObj.ToString() : "";
                    if (!string.IsNullOrEmpty(clipStr))
                    {
                        FormattedText cellFt = new FormattedText(clipStr, System.Globalization.CultureInfo.CurrentCulture, FlowDirection.LeftToRight, tf, fs, Brushes.White, pixelsPerDip);
                        maxNeededW = Math.Max(maxNeededW, cellFt.WidthIncludingTrailingWhitespace + 26.0);
                    }
                }
            }

            col.Width = DataGridLength.Auto;
            grid.UpdateLayout();
            maxNeededW = Math.Max(maxNeededW, col.ActualWidth + 6.0);
            double targetW = ClampSafe(Math.Ceiling(Math.Max(col.MinWidth, maxNeededW)), Math.Max(36.0, col.MinWidth), 1400.0);
            col.Width = new DataGridLength(targetW);
            grid.UpdateLayout();
        }

        public static void AutoSizeAllTableColumnsAndRows(DataGrid grid)
        {
            if (grid == null) return;
            grid.RowHeight = double.NaN;
            grid.CanUserResizeRows = true;
            grid.CanUserResizeColumns = true;
            for (int i = 0; i < grid.Columns.Count; i++)
            {
                DataGridColumn col = grid.Columns[i];
                if (col == null || col.Visibility != Visibility.Visible) continue;
                AutoSizeTableColumnWidth(grid, col);
            }
            for (int r = 0; r < grid.Items.Count; r++)
            {
                DataGridRow row = grid.ItemContainerGenerator.ContainerFromIndex(r) as DataGridRow;
                if (row != null) row.Height = double.NaN;
            }
            grid.UpdateLayout();
        }

        /// <summary>
        /// Column header style displaying standard up/down sort arrows (▲/▼) on every column header,
        /// highlighting the active direction when sorted ascending or descending.
        /// </summary>
        private static Style BuildSortableColumnHeaderStyle(double headerFontSize)
        {
            Style headerStyle = new Style(typeof(DataGridColumnHeader));
            headerStyle.Setters.Add(new Setter(Control.BackgroundProperty, BrushHeaderBg));
            headerStyle.Setters.Add(new Setter(Control.ForegroundProperty, BrushTextSecondary));
            headerStyle.Setters.Add(new Setter(Control.FontWeightProperty, FontWeights.SemiBold));
            headerStyle.Setters.Add(new Setter(Control.FontSizeProperty, headerFontSize));
            headerStyle.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(9, 5, 7, 5)));
            headerStyle.Setters.Add(new Setter(Control.BorderBrushProperty, BrushBorder));
            headerStyle.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(0, 0, 1, 1)));
            headerStyle.Setters.Add(new Setter(FrameworkElement.MinHeightProperty, Math.Max(28.0, Math.Round(headerFontSize * 2.55))));
            headerStyle.Setters.Add(new Setter(FrameworkElement.CursorProperty, System.Windows.Input.Cursors.Hand));

            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "HdrBd";
            bd.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            bd.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            bd.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            bd.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));

            FrameworkElementFactory grid = new FrameworkElementFactory(typeof(Grid));
            grid.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);

            FrameworkElementFactory colTitle = new FrameworkElementFactory(typeof(ColumnDefinition));
            colTitle.SetValue(ColumnDefinition.WidthProperty, new GridLength(1, GridUnitType.Star));
            grid.AppendChild(colTitle);

            FrameworkElementFactory colArrows = new FrameworkElementFactory(typeof(ColumnDefinition));
            colArrows.SetValue(ColumnDefinition.WidthProperty, GridLength.Auto);
            grid.AppendChild(colArrows);

            FrameworkElementFactory cp = new FrameworkElementFactory(typeof(ContentPresenter));
            cp.SetValue(Grid.ColumnProperty, 0);
            cp.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            cp.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 5, 0));
            grid.AppendChild(cp);

            FrameworkElementFactory arrowStack = new FrameworkElementFactory(typeof(StackPanel));
            arrowStack.Name = "SortArrows";
            arrowStack.SetValue(Grid.ColumnProperty, 1);
            arrowStack.SetValue(StackPanel.OrientationProperty, Orientation.Vertical);
            arrowStack.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);

            FrameworkElementFactory upArrow = new FrameworkElementFactory(typeof(TextBlock));
            upArrow.Name = "UpArrow";
            upArrow.SetValue(TextBlock.TextProperty, "▲");
            upArrow.SetValue(TextBlock.FontSizeProperty, 6.8);
            upArrow.SetValue(TextBlock.LineHeightProperty, 7.2);
            upArrow.SetValue(TextBlock.LineStackingStrategyProperty, LineStackingStrategy.BlockLineHeight);
            upArrow.SetValue(TextBlock.ForegroundProperty, BrushTextMuted);
            upArrow.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);

            FrameworkElementFactory downArrow = new FrameworkElementFactory(typeof(TextBlock));
            downArrow.Name = "DownArrow";
            downArrow.SetValue(TextBlock.TextProperty, "▼");
            downArrow.SetValue(TextBlock.FontSizeProperty, 6.8);
            downArrow.SetValue(TextBlock.LineHeightProperty, 7.2);
            downArrow.SetValue(TextBlock.LineStackingStrategyProperty, LineStackingStrategy.BlockLineHeight);
            downArrow.SetValue(TextBlock.ForegroundProperty, BrushTextMuted);
            downArrow.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);

            arrowStack.AppendChild(upArrow);
            arrowStack.AppendChild(downArrow);
            grid.AppendChild(arrowStack);

            bd.AppendChild(grid);

            // Wrap header border with native WPF PART_LeftHeaderGripper & PART_RightHeaderGripper Thumbs
            // so users can manually drag-resize any column AND double-click the divider to auto-size!
            Style gripperStyle = new Style(typeof(Thumb));
            gripperStyle.Setters.Add(new Setter(FrameworkElement.WidthProperty, 7.0));
            gripperStyle.Setters.Add(new Setter(Control.BackgroundProperty, Brushes.Transparent));
            gripperStyle.Setters.Add(new Setter(FrameworkElement.CursorProperty, System.Windows.Input.Cursors.SizeWE));
            FrameworkElementFactory gripBd = new FrameworkElementFactory(typeof(Border));
            gripBd.Name = "GripLine";
            gripBd.SetValue(Border.BackgroundProperty, Brushes.Transparent);
            gripBd.SetValue(Border.BorderBrushProperty, Brushes.Transparent);
            gripBd.SetValue(Border.BorderThicknessProperty, new Thickness(0, 0, 1.5, 0));
            ControlTemplate gripTmpl = new ControlTemplate(typeof(Thumb));
            gripTmpl.VisualTree = gripBd;
            Trigger gripHover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            gripHover.Setters.Add(new Setter(Border.BorderBrushProperty, BrushCyan, "GripLine"));
            gripTmpl.Triggers.Add(gripHover);
            gripperStyle.Setters.Add(new Setter(Control.TemplateProperty, gripTmpl));

            FrameworkElementFactory leftGrip = new FrameworkElementFactory(typeof(Thumb));
            leftGrip.Name = "PART_LeftHeaderGripper";
            leftGrip.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Left);
            leftGrip.SetValue(FrameworkElement.StyleProperty, gripperStyle);

            FrameworkElementFactory rightGrip = new FrameworkElementFactory(typeof(Thumb));
            rightGrip.Name = "PART_RightHeaderGripper";
            rightGrip.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Right);
            rightGrip.SetValue(FrameworkElement.StyleProperty, gripperStyle);

            FrameworkElementFactory rootHdr = new FrameworkElementFactory(typeof(Grid));
            rootHdr.AppendChild(bd);
            rootHdr.AppendChild(leftGrip);
            rootHdr.AppendChild(rightGrip);

            ControlTemplate tmpl = new ControlTemplate(typeof(DataGridColumnHeader));
            tmpl.VisualTree = rootHdr;

            Trigger fillerColTrig = new Trigger { Property = DataGridColumnHeader.CanUserSortProperty, Value = false };
            fillerColTrig.Setters.Add(new Setter(UIElement.VisibilityProperty, Visibility.Collapsed, "SortArrows"));
            fillerColTrig.Setters.Add(new Setter(FrameworkElement.CursorProperty, System.Windows.Input.Cursors.Arrow));
            tmpl.Triggers.Add(fillerColTrig);

            Trigger nullHeaderTrig = new Trigger { Property = ContentControl.ContentProperty, Value = null };
            nullHeaderTrig.Setters.Add(new Setter(UIElement.VisibilityProperty, Visibility.Collapsed, "SortArrows"));
            nullHeaderTrig.Setters.Add(new Setter(Border.BorderThicknessProperty, new Thickness(0, 0, 0, 1), "HdrBd"));
            nullHeaderTrig.Setters.Add(new Setter(UIElement.IsHitTestVisibleProperty, false));
            nullHeaderTrig.Setters.Add(new Setter(FrameworkElement.CursorProperty, System.Windows.Input.Cursors.Arrow));
            tmpl.Triggers.Add(nullHeaderTrig);

            Trigger hoverTrig = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hoverTrig.Setters.Add(new Setter(Border.BackgroundProperty, BrushCardAltBg, "HdrBd"));
            hoverTrig.Setters.Add(new Setter(Control.ForegroundProperty, BrushTextPrimary));
            tmpl.Triggers.Add(hoverTrig);

            Trigger ascTrig = new Trigger { Property = DataGridColumnHeader.SortDirectionProperty, Value = ListSortDirection.Ascending };
            ascTrig.Setters.Add(new Setter(Control.ForegroundProperty, BrushEmerald));
            ascTrig.Setters.Add(new Setter(TextBlock.ForegroundProperty, BrushEmerald, "UpArrow"));
            ascTrig.Setters.Add(new Setter(UIElement.OpacityProperty, 0.25, "DownArrow"));
            tmpl.Triggers.Add(ascTrig);

            Trigger descTrig = new Trigger { Property = DataGridColumnHeader.SortDirectionProperty, Value = ListSortDirection.Descending };
            descTrig.Setters.Add(new Setter(Control.ForegroundProperty, BrushEmerald));
            descTrig.Setters.Add(new Setter(TextBlock.ForegroundProperty, BrushEmerald, "DownArrow"));
            descTrig.Setters.Add(new Setter(UIElement.OpacityProperty, 0.25, "UpArrow"));
            tmpl.Triggers.Add(descTrig);

            headerStyle.Setters.Add(new Setter(Control.TemplateProperty, tmpl));
            return headerStyle;
        }

        public static DataGridTextColumn MakeGridCol(string header, string bindingPath, DataGridLength width, bool monoFont)
        {
            return MakeAutoCol(header, bindingPath, monoFont, 44, 420);
        }

        /// <summary>
        /// Builds a DataGridTemplateColumn displaying a real national flag to the left of the full country name
        /// (preserving sorting, clipboard copy, manual/auto column resizing, and Edit Columns visibility toggling).
        /// </summary>
        public static DataGridTemplateColumn MakeCountryFlagColumn(
            string header,
            string codeBindingPath,
            string explicitNameBindingPath,
            string sortPath,
            double minWidth,
            double maxWidth,
            bool starWidth = false,
            bool parseCodeFromGeoText = false)
        {
            FrameworkElementFactory rowSp = new FrameworkElementFactory(typeof(StackPanel));
            rowSp.SetValue(StackPanel.OrientationProperty, Orientation.Horizontal);
            rowSp.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            rowSp.SetValue(FrameworkElement.MarginProperty, new Thickness(6, 2, 6, 2));

            IValueConverter bmpConv = parseCodeFromGeoText
                ? CountryFlagDrawingRenderer.CountryCodeToFlagBitmapConverter.GeoTextInstance
                : CountryFlagDrawingRenderer.CountryCodeToFlagBitmapConverter.Instance;
            IValueConverter visConv = parseCodeFromGeoText
                ? CountryFlagDrawingRenderer.CountryCodeToFlagVisibilityConverter.GeoTextInstance
                : CountryFlagDrawingRenderer.CountryCodeToFlagVisibilityConverter.Instance;

            FrameworkElementFactory flagBd = new FrameworkElementFactory(typeof(Border));
            flagBd.SetValue(FrameworkElement.WidthProperty, 24.0);
            flagBd.SetValue(FrameworkElement.HeightProperty, 16.0);
            flagBd.SetValue(Border.BackgroundProperty, FreezeBrush(Color.FromArgb(180, 12, 18, 30)));
            flagBd.SetValue(Border.BorderBrushProperty, BrushBorderBright);
            flagBd.SetValue(Border.BorderThicknessProperty, new Thickness(1));
            flagBd.SetValue(Border.CornerRadiusProperty, new CornerRadius(2));
            flagBd.SetValue(Border.PaddingProperty, new Thickness(0.5));
            flagBd.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 6, 0));
            flagBd.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            flagBd.SetValue(UIElement.SnapsToDevicePixelsProperty, true);
            flagBd.SetBinding(UIElement.VisibilityProperty, new Binding(codeBindingPath) { Converter = visConv });

            FrameworkElementFactory flagImg = new FrameworkElementFactory(typeof(Image));
            flagImg.SetValue(Image.StretchProperty, Stretch.Uniform);
            flagImg.SetValue(RenderOptions.BitmapScalingModeProperty, BitmapScalingMode.HighQuality);
            flagImg.SetValue(UIElement.SnapsToDevicePixelsProperty, true);
            flagImg.SetValue(FrameworkElement.UseLayoutRoundingProperty, true);
            flagImg.SetBinding(Image.SourceProperty, new Binding(codeBindingPath) { Converter = bmpConv });
            flagBd.AppendChild(flagImg);
            rowSp.AppendChild(flagBd);

            Binding nameBinding = !string.IsNullOrEmpty(explicitNameBindingPath)
                ? new Binding(explicitNameBindingPath)
                : new Binding(codeBindingPath) { Converter = CountryFlagDrawingRenderer.CountryCodeToFullNameConverter.Instance };

            FrameworkElementFactory nameTb = new FrameworkElementFactory(typeof(TextBlock));
            nameTb.SetBinding(TextBlock.TextProperty, nameBinding);
            nameTb.SetBinding(FrameworkElement.ToolTipProperty, nameBinding);
            nameTb.SetValue(TextBlock.FontFamilyProperty, FontUi);
            nameTb.SetValue(TextBlock.FontSizeProperty, 11.5);
            nameTb.SetValue(TextBlock.FontWeightProperty, FontWeights.SemiBold);
            nameTb.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);
            nameTb.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            nameTb.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            rowSp.AppendChild(nameTb);

            DataTemplate tmpl = new DataTemplate { VisualTree = rowSp };
            tmpl.Seal();

            string effSort = !string.IsNullOrEmpty(sortPath) ? sortPath : (!string.IsNullOrEmpty(explicitNameBindingPath) ? explicitNameBindingPath : codeBindingPath);
            DataGridTemplateColumn col = new DataGridTemplateColumn
            {
                Header = header,
                CellTemplate = tmpl,
                SortMemberPath = effSort,
                ClipboardContentBinding = nameBinding,
                CanUserSort = true,
                CanUserResize = true,
                Width = starWidth ? new DataGridLength(1, DataGridLengthUnitType.Star) : DataGridLength.Auto,
                MinWidth = minWidth,
                MaxWidth = double.PositiveInfinity
            };
            if (!starWidth && !double.IsInfinity(maxWidth) && maxWidth > minWidth)
            {
                col.Width = new DataGridLength(Math.Min(Math.Max(minWidth, 138.0), maxWidth));
            }
            return col;
        }

        public static DataGridTextColumn MakeInfraCol(string header, string bindingPath, string tooltipBindingPath, double minWidth, double maxWidth)
        {
            Style txtStyle = new Style(typeof(TextBlock));
            txtStyle.Setters.Add(new Setter(TextBlock.TextWrappingProperty, TextWrapping.Wrap));
            txtStyle.Setters.Add(new Setter(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis));
            txtStyle.Setters.Add(new Setter(FrameworkElement.MaxHeightProperty, 148.0));
            txtStyle.Setters.Add(new Setter(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center));
            txtStyle.Setters.Add(new Setter(TextBlock.PaddingProperty, new Thickness(6, 2, 6, 2)));
            txtStyle.Setters.Add(new Setter(FrameworkElement.ToolTipProperty, new Binding(string.IsNullOrEmpty(tooltipBindingPath) ? bindingPath : tooltipBindingPath)));
            txtStyle.Setters.Add(new Setter(TextBlock.FontFamilyProperty, FontMono));
            txtStyle.Setters.Add(new Setter(TextBlock.FontSizeProperty, 10.9));

            DataGridTextColumn col = new DataGridTextColumn
            {
                Header = header,
                Binding = new Binding(bindingPath),
                SortMemberPath = bindingPath,
                CanUserSort = true,
                CanUserResize = true,
                Width = DataGridLength.Auto,
                MinWidth = minWidth,
                MaxWidth = double.PositiveInfinity,
                ElementStyle = txtStyle
            };
            if (!double.IsInfinity(maxWidth) && maxWidth > minWidth)
            {
                col.SetValue(TableColumnSoftInitialMaxProperty, maxWidth);
            }
            return col;
        }

        public static DataGridTextColumn MakeAutoCol(string header, string bindingPath, bool monoFont, double minWidth, double maxWidth)
        {
            bool allowWrap = double.IsInfinity(maxWidth) || maxWidth >= 135.0;
            Style txtStyle = new Style(typeof(TextBlock));
            txtStyle.Setters.Add(new Setter(TextBlock.TextWrappingProperty, allowWrap ? TextWrapping.Wrap : TextWrapping.NoWrap));
            txtStyle.Setters.Add(new Setter(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis));
            if (allowWrap)
            {
                txtStyle.Setters.Add(new Setter(FrameworkElement.MaxHeightProperty, 152.0));
            }
            txtStyle.Setters.Add(new Setter(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center));
            txtStyle.Setters.Add(new Setter(TextBlock.PaddingProperty, new Thickness(6, 2, 6, 2)));
            txtStyle.Setters.Add(new Setter(FrameworkElement.ToolTipProperty, new Binding(bindingPath)));
            if (monoFont)
            {
                txtStyle.Setters.Add(new Setter(TextBlock.FontFamilyProperty, FontMono));
                txtStyle.Setters.Add(new Setter(TextBlock.FontSizeProperty, 11.5));
            }

            DataGridTextColumn col = new DataGridTextColumn
            {
                Header = header,
                Binding = new Binding(bindingPath),
                SortMemberPath = bindingPath,
                CanUserSort = true,
                CanUserResize = true,
                Width = DataGridLength.Auto,
                MinWidth = minWidth,
                MaxWidth = double.PositiveInfinity,
                ElementStyle = txtStyle
            };
            if (!double.IsInfinity(maxWidth) && maxWidth > minWidth)
            {
                col.SetValue(TableColumnSoftInitialMaxProperty, maxWidth);
            }
            return col;
        }

        public static DataGridTextColumn MakeRightAutoCol(string header, string bindingPath, string sortPath, double minWidth, double maxWidth)
        {
            Style txtStyle = new Style(typeof(TextBlock));
            txtStyle.Setters.Add(new Setter(TextBlock.TextWrappingProperty, TextWrapping.NoWrap));
            txtStyle.Setters.Add(new Setter(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis));
            txtStyle.Setters.Add(new Setter(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center));
            txtStyle.Setters.Add(new Setter(TextBlock.TextAlignmentProperty, TextAlignment.Right));
            txtStyle.Setters.Add(new Setter(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Right));
            txtStyle.Setters.Add(new Setter(TextBlock.PaddingProperty, new Thickness(6, 2, 8, 2)));
            txtStyle.Setters.Add(new Setter(FrameworkElement.ToolTipProperty, new Binding(bindingPath)));
            txtStyle.Setters.Add(new Setter(TextBlock.FontFamilyProperty, FontMono));
            txtStyle.Setters.Add(new Setter(TextBlock.FontSizeProperty, 11.3));

            return new DataGridTextColumn
            {
                Header = header,
                Binding = new Binding(bindingPath),
                SortMemberPath = string.IsNullOrEmpty(sortPath) ? bindingPath : sortPath,
                CanUserSort = true,
                CanUserResize = true,
                Width = DataGridLength.Auto,
                MinWidth = minWidth,
                MaxWidth = double.PositiveInfinity,
                ElementStyle = txtStyle
            };
        }

        /// <summary>
        /// Builds a tactile 3D bevelled octagonal STOP Sign button (or 3D emerald "▶ RESUME" button when lockdown is active)
        /// <summary>
        /// Builds a sleek, theme-matched 1:1 regular 3D octagonal Emergency Firewall STOP sign button
        /// sized cleanly (32x32 face) to match the Page Tab row height without bloating the toolbar.
        /// </summary>
        public static Button Make3dEmergencyStopResumeButton(bool isLockdownEngaged)
        {
            Button btn = new Button
            {
                Width = 46,
                Height = 46,
                Cursor = System.Windows.Input.Cursors.Hand,
                Background = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                Padding = new Thickness(0),
                Margin = new Thickness(6, 0, 2, 2),
                VerticalAlignment = VerticalAlignment.Bottom,
                HorizontalAlignment = HorizontalAlignment.Right
            };

            FrameworkElementFactory host = new FrameworkElementFactory(typeof(Border));
            host.Name = "OctHost";
            host.SetValue(Border.BackgroundProperty, Brushes.Transparent);
            FrameworkElementFactory cp = new FrameworkElementFactory(typeof(ContentPresenter));
            host.AppendChild(cp);

            ControlTemplate tmpl = new ControlTemplate(typeof(Button));
            tmpl.VisualTree = host;

            Trigger hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hover.Setters.Add(new Setter(UIElement.OpacityProperty, 0.90, "OctHost"));
            tmpl.Triggers.Add(hover);

            Trigger pressed = new Trigger { Property = ButtonBase.IsPressedProperty, Value = true };
            pressed.Setters.Add(new Setter(FrameworkElement.RenderTransformProperty, new TranslateTransform(0, 1.1), "OctHost"));
            tmpl.Triggers.Add(pressed);

            btn.Template = tmpl;
            Update3dEmergencyStopResumeButton(btn, isLockdownEngaged);
            return btn;
        }

        public static void Update3dEmergencyStopResumeButton(Button btn, bool isLockdownEngaged)
        {
            if (btn == null) return;
            string stateTag = isLockdownEngaged ? "LOCKDOWN_ON" : "LOCKDOWN_OFF";
            if (Equals(btn.Tag, stateTag)) return;
            btn.Tag = stateTag;

            // Exact 1:1 regular octagon geometry: cut = S / (2 + sqrt(2)) = 0.29289322 * S (all 8 sides equal length)
            const double OctFactor = 0.29289322;
            double canvasW = 46.0;
            double canvasH = 46.0;
            double faceSize = 44.0;
            double faceLeft = 1.0;
            double faceTop = 0.4;

            Grid canvas = new Grid { Width = canvasW, Height = canvasH, ClipToBounds = false };

            // 1. Subtle 3D Bottom Bevel / Rim Octagon (+1.6px Y) matched to dark tactical console theme
            Polygon shadowOct = new Polygon
            {
                Points = BuildRegularOctagonPoints(faceLeft, faceTop + 1.6, faceSize),
                Fill = new SolidColorBrush(isLockdownEngaged ? Color.FromRgb(4, 47, 34) : Color.FromRgb(72, 10, 18)),
                Stroke = new SolidColorBrush(isLockdownEngaged ? Color.FromRgb(6, 78, 59) : Color.FromRgb(96, 16, 26)),
                StrokeThickness = 0.85
            };
            canvas.Children.Add(shadowOct);

            // 2. Main 3D Sign Face Regular Octagon (1:1 square bounding box, deep theme-matched crimson / emerald)
            LinearGradientBrush faceGrad = new LinearGradientBrush
            {
                StartPoint = new Point(0.3, 0.0),
                EndPoint = new Point(0.7, 1.0)
            };
            if (isLockdownEngaged)
            {
                faceGrad.GradientStops.Add(new GradientStop(Color.FromRgb(16, 185, 129), 0.0));
                faceGrad.GradientStops.Add(new GradientStop(Color.FromRgb(5, 150, 105), 0.55));
                faceGrad.GradientStops.Add(new GradientStop(Color.FromRgb(6, 95, 70), 1.0));
            }
            else
            {
                faceGrad.GradientStops.Add(new GradientStop(Color.FromRgb(220, 38, 56), 0.0));
                faceGrad.GradientStops.Add(new GradientStop(Color.FromRgb(185, 20, 36), 0.55));
                faceGrad.GradientStops.Add(new GradientStop(Color.FromRgb(136, 14, 26), 1.0));
            }

            Polygon faceOct = new Polygon
            {
                Points = BuildRegularOctagonPoints(faceLeft, faceTop, faceSize),
                Fill = faceGrad,
                Stroke = new SolidColorBrush(isLockdownEngaged ? Color.FromRgb(52, 211, 153) : Color.FromRgb(244, 63, 94)),
                StrokeThickness = 0.85
            };
            canvas.Children.Add(faceOct);

            // 3. Parallel Inner Octagon Ring (crisp off-white matching dark UI contrast)
            double ringInset = 2.1;
            double ringSize = faceSize - (ringInset * 2.0);
            Polygon whiteRing = new Polygon
            {
                Points = BuildRegularOctagonPoints(faceLeft + ringInset, faceTop + ringInset, ringSize),
                Fill = Brushes.Transparent,
                Stroke = new SolidColorBrush(Color.FromArgb(220, 241, 245, 249)),
                StrokeThickness = 1.15
            };
            canvas.Children.Add(whiteRing);

            // 4. Subtle Upper-Half 3D Specular Highlight Facet
            double glossInset = 2.8;
            double glossSize = faceSize - (glossInset * 2.0);
            double glossCut = glossSize * OctFactor;
            double gLeft = faceLeft + glossInset;
            double gRight = gLeft + glossSize;
            double gTop = faceTop + glossInset;
            double gMidY = faceTop + (faceSize * 0.46);

            LinearGradientBrush glossGrad = new LinearGradientBrush
            {
                StartPoint = new Point(0.5, 0.0),
                EndPoint = new Point(0.5, 1.0)
            };
            glossGrad.GradientStops.Add(new GradientStop(Color.FromArgb(52, 255, 255, 255), 0.0));
            glossGrad.GradientStops.Add(new GradientStop(Color.FromArgb(6, 255, 255, 255), 1.0));
            Polygon glossPoly = new Polygon
            {
                Points = new PointCollection
                {
                    new Point(gLeft + glossCut, gTop),
                    new Point(gRight - glossCut, gTop),
                    new Point(gRight, gTop + glossCut),
                    new Point(gRight, gMidY),
                    new Point(gLeft, gMidY),
                    new Point(gLeft, gTop + glossCut)
                },
                Fill = glossGrad,
                IsHitTestVisible = false
            };
            canvas.Children.Add(glossPoly);

            // 5. Stacked Two-Line Label ("BLOCK / TRAFFIC" or "RESUME / TRAFFIC") inside the 1:1 Octagon
            Grid faceLabelHost = new Grid
            {
                Width = faceSize,
                Height = faceSize,
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(faceLeft, faceTop, 0, 0),
                IsHitTestVisible = false
            };

            string topWord = isLockdownEngaged ? "RESUME" : "BLOCK";
            string bottomWord = "TRAFFIC";
            double topFontSize = isLockdownEngaged ? 8.1 : 8.9;
            double bottomFontSize = 9.0;

            ScaleTransform topCondense = new ScaleTransform(isLockdownEngaged ? 0.80 : 0.85, 1.06);
            topCondense.Freeze();
            ScaleTransform bottomCondense = new ScaleTransform(0.83, 1.09);
            bottomCondense.Freeze();
            Brush shadowBrush = new SolidColorBrush(Color.FromArgb(170, 0, 0, 0));

            StackPanel shadowStack = new StackPanel
            {
                Orientation = Orientation.Vertical,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0.9, 0, 0)
            };
            shadowStack.Children.Add(new TextBlock
            {
                Text = topWord,
                FontFamily = FontUi,
                FontSize = topFontSize,
                FontWeight = FontWeights.ExtraBold,
                Foreground = shadowBrush,
                LayoutTransform = topCondense,
                HorizontalAlignment = HorizontalAlignment.Center,
                Margin = new Thickness(0, 0, 0, -1.6)
            });
            shadowStack.Children.Add(new TextBlock
            {
                Text = bottomWord,
                FontFamily = FontUi,
                FontSize = bottomFontSize,
                FontWeight = FontWeights.ExtraBold,
                Foreground = shadowBrush,
                LayoutTransform = bottomCondense,
                HorizontalAlignment = HorizontalAlignment.Center
            });
            faceLabelHost.Children.Add(shadowStack);

            StackPanel fgStack = new StackPanel
            {
                Orientation = Orientation.Vertical,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, -0.2, 0, 0)
            };
            fgStack.Children.Add(new TextBlock
            {
                Text = topWord,
                FontFamily = FontUi,
                FontSize = topFontSize,
                FontWeight = FontWeights.ExtraBold,
                Foreground = BrushSoftWhite,
                LayoutTransform = topCondense,
                HorizontalAlignment = HorizontalAlignment.Center,
                Margin = new Thickness(0, 0, 0, -1.6)
            });
            fgStack.Children.Add(new TextBlock
            {
                Text = bottomWord,
                FontFamily = FontUi,
                FontSize = bottomFontSize,
                FontWeight = FontWeights.ExtraBold,
                Foreground = BrushSoftWhite,
                LayoutTransform = bottomCondense,
                HorizontalAlignment = HorizontalAlignment.Center
            });
            faceLabelHost.Children.Add(fgStack);

            canvas.Children.Add(faceLabelHost);

            btn.Content = canvas;
            btn.ToolTip = isLockdownEngaged
                ? "Emergency Lockdown is ACTIVE — click RESUME TRAFFIC to unlock Windows Firewall and restore normal traffic"
                : "STOP TRAFFIC — block all network traffic and lock down Windows Firewall across all connections";
        }

        private static PointCollection BuildRegularOctagonPoints(double left, double top, double size)
        {
            double cut = size * 0.29289322;
            double right = left + size;
            double bottom = top + size;
            return BuildOctagonPoints(left, top, right, bottom, cut);
        }

        private static PointCollection BuildOctagonPoints(double left, double top, double right, double bottom, double cut)
        {
            return new PointCollection
            {
                new Point(left + cut, top),
                new Point(right - cut, top),
                new Point(right, top + cut),
                new Point(right, bottom - cut),
                new Point(right - cut, bottom),
                new Point(left + cut, bottom),
                new Point(left, bottom - cut),
                new Point(left, top + cut)
            };
        }

        public static DataGridTextColumn MakeStarCol(string header, string bindingPath, bool monoFont, double minWidth)
        {
            Style txtStyle = new Style(typeof(TextBlock));
            txtStyle.Setters.Add(new Setter(TextBlock.TextWrappingProperty, TextWrapping.Wrap));
            txtStyle.Setters.Add(new Setter(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis));
            txtStyle.Setters.Add(new Setter(FrameworkElement.MaxHeightProperty, 160.0));
            txtStyle.Setters.Add(new Setter(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center));
            txtStyle.Setters.Add(new Setter(TextBlock.PaddingProperty, new Thickness(6, 2, 6, 2)));
            txtStyle.Setters.Add(new Setter(FrameworkElement.ToolTipProperty, new Binding(bindingPath)));
            if (monoFont)
            {
                txtStyle.Setters.Add(new Setter(TextBlock.FontFamilyProperty, FontMono));
                txtStyle.Setters.Add(new Setter(TextBlock.FontSizeProperty, 11.5));
            }

            return new DataGridTextColumn
            {
                Header = header,
                Binding = new Binding(bindingPath),
                SortMemberPath = bindingPath,
                CanUserSort = true,
                CanUserResize = true,
                Width = new DataGridLength(1, DataGridLengthUnitType.Star),
                MinWidth = minWidth,
                MaxWidth = double.PositiveInfinity,
                ElementStyle = txtStyle
            };
        }

        private const string MenuKindHeader = "BT_HEADER";
        private const string MenuKindSection = "BT_SECTION";
        private const string MenuKindSeparator = "BT_SEP";
        private const string MenuKindItem = "BT_ITEM";
        private const string MenuKindSubMenu = "BT_SUBMENU";

        private static readonly DependencyProperty MenuKindTagProperty =
            DependencyProperty.RegisterAttached("MenuKindTag", typeof(string), typeof(WidgetTheme), new PropertyMetadata(null));

        private static readonly DependencyProperty MenuSurfaceKeyTagProperty =
            DependencyProperty.RegisterAttached("MenuSurfaceKeyTag", typeof(string), typeof(WidgetTheme), new PropertyMetadata(null));

        private static readonly DependencyProperty MenuCornerRadiusProperty =
            DependencyProperty.RegisterAttached("MenuCornerRadius", typeof(CornerRadius), typeof(WidgetTheme), new PropertyMetadata(new CornerRadius(4)));

        public static CornerRadius GetMenuCornerRadius(DependencyObject obj)
        {
            return obj != null ? (CornerRadius)obj.GetValue(MenuCornerRadiusProperty) : new CornerRadius(4);
        }

        public static void SetMenuCornerRadius(DependencyObject obj, CornerRadius val)
        {
            if (obj != null) obj.SetValue(MenuCornerRadiusProperty, val);
        }

        public static ContextMenu MakeBlueTeamContextMenu()
        {
            ContextMenu cm = new ContextMenu
            {
                Background = BrushWindowBg,
                BorderBrush = BrushBorderBright,
                BorderThickness = new Thickness(1.2),
                Padding = new Thickness(6),
                MinWidth = 300,
                MaxWidth = 455,
                HasDropShadow = true
            };

            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.SetValue(Border.BackgroundProperty, BrushWindowBg);
            bd.SetValue(Border.BorderBrushProperty, BrushBorderBright);
            bd.SetValue(Border.BorderThicknessProperty, new Thickness(1.2));
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(8));
            bd.SetValue(Border.PaddingProperty, new Thickness(6));
            bd.SetValue(FrameworkElement.MinWidthProperty, 300.0);
            bd.SetValue(FrameworkElement.MaxWidthProperty, 455.0);
            bd.SetValue(UIElement.EffectProperty, new System.Windows.Media.Effects.DropShadowEffect
            {
                BlurRadius = 16,
                ShadowDepth = 4,
                Direction = 270,
                Opacity = 0.56,
                Color = Colors.Black
            });

            FrameworkElementFactory sp = new FrameworkElementFactory(typeof(StackPanel));
            sp.SetValue(Panel.IsItemsHostProperty, true);
            sp.SetValue(System.Windows.Input.KeyboardNavigation.DirectionalNavigationProperty, System.Windows.Input.KeyboardNavigationMode.Cycle);
            bd.AppendChild(sp);

            ControlTemplate tmpl = new ControlTemplate(typeof(ContextMenu));
            tmpl.VisualTree = bd;
            cm.Template = tmpl;

            cm.Opened += delegate
            {
                FinalizeContextMenuSectionShading(cm);
            };
            return cm;
        }

        /// <summary>
        /// Renders a flush, pixel-aligned Target Header Banner inside a ContextMenu as a native non-interactive MenuItem
        /// so WPF never injects default wrapper gutters or margin offsets.
        /// </summary>
        public static MenuItem MakeBlueTeamMenuHeader(string title, string subtitle)
        {
            SurfaceResolvedBrushes pal = SurfaceThemePalette.Resolve("menu.header");

            Border hdr = new Border
            {
                Background = pal.MenuSectionHeaderBackground,
                BorderBrush = pal.MenuSectionBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 7, 10, 7),
                Margin = new Thickness(0, 0, 0, 5),
                HorizontalAlignment = HorizontalAlignment.Stretch
            };

            Grid row = new Grid { HorizontalAlignment = HorizontalAlignment.Stretch };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            Border leftBar = new Border
            {
                Width = 3.5,
                CornerRadius = new CornerRadius(1.8),
                Background = pal.MenuSectionAccentBar,
                Margin = new Thickness(0, 1, 9, 1),
                VerticalAlignment = VerticalAlignment.Stretch
            };
            Grid.SetColumn(leftBar, 0);
            row.Children.Add(leftBar);

            StackPanel sp = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            TextBlock tbTitle = new TextBlock
            {
                Text = string.IsNullOrWhiteSpace(title) ? "Forensic Target" : title.Trim(),
                FontFamily = FontUi,
                FontSize = 12.3,
                FontWeight = FontWeights.Bold,
                Foreground = pal.MenuSectionTitleForeground,
                TextAlignment = TextAlignment.Left,
                HorizontalAlignment = HorizontalAlignment.Left,
                TextWrapping = TextWrapping.NoWrap,
                TextTrimming = TextTrimming.CharacterEllipsis,
                MaxWidth = 412
            };
            sp.Children.Add(tbTitle);

            if (!string.IsNullOrWhiteSpace(subtitle))
            {
                TextBlock tbSub = new TextBlock
                {
                    Text = subtitle.Trim(),
                    FontFamily = FontMono,
                    FontSize = 10.1,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = BrushTextSecondary,
                    TextAlignment = TextAlignment.Left,
                    HorizontalAlignment = HorizontalAlignment.Left,
                    Margin = new Thickness(0, 2, 0, 0),
                    TextWrapping = TextWrapping.NoWrap,
                    TextTrimming = TextTrimming.CharacterEllipsis,
                    MaxWidth = 412
                };
                sp.Children.Add(tbSub);
            }
            Grid.SetColumn(sp, 1);
            row.Children.Add(sp);
            hdr.Child = row;

            return WrapStaticMenuChromeElement(hdr, MenuKindHeader, "menu.header");
        }

        /// <summary>
        /// Renders a crisp, high-visibility Section Title band at the top of each gently shaded right-click menu section.
        /// </summary>
        public static MenuItem MakeBlueTeamSectionLabel(string sectionTitle)
        {
            string cleanTitle = (sectionTitle ?? "").Trim().ToUpperInvariant();
            string surfaceKey = SurfaceColorCatalog.ClassifyMenuSectionSurfaceKey(cleanTitle);
            SurfaceResolvedBrushes pal = SurfaceThemePalette.Resolve(surfaceKey);

            Border secHdr = new Border
            {
                Background = pal.MenuSectionHeaderBackground,
                BorderBrush = pal.MenuSectionBorder,
                BorderThickness = new Thickness(1, 1, 1, 1),
                CornerRadius = new CornerRadius(6, 6, 0, 0),
                Padding = new Thickness(10, 5.5, 10, 5.0),
                Margin = new Thickness(0, 5, 0, 0),
                HorizontalAlignment = HorizontalAlignment.Stretch
            };

            Grid g = new Grid { HorizontalAlignment = HorizontalAlignment.Stretch };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            Border pill = new Border
            {
                Width = 3.0,
                Height = 12.0,
                CornerRadius = new CornerRadius(1.5),
                Background = pal.MenuSectionAccentBar,
                Margin = new Thickness(0, 0, 7, 0),
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(pill, 0);
            g.Children.Add(pill);

            TextBlock tb = new TextBlock
            {
                Text = cleanTitle,
                FontFamily = FontMono,
                FontSize = 10.9,
                FontWeight = FontWeights.Bold,
                Foreground = pal.MenuSectionTitleForeground,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Left,
                TextAlignment = TextAlignment.Left,
                TextWrapping = TextWrapping.NoWrap,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            Grid.SetColumn(tb, 1);
            g.Children.Add(tb);
            secHdr.Child = g;

            return WrapStaticMenuChromeElement(secHdr, MenuKindSection, surfaceKey);
        }

        public static MenuItem MakeBlueTeamMenuSeparator()
        {
            Border lineHost = new Border
            {
                Background = Brushes.Transparent,
                BorderBrush = Brushes.Transparent,
                BorderThickness = new Thickness(1, 0, 1, 0),
                Padding = new Thickness(8, 3, 8, 3),
                HorizontalAlignment = HorizontalAlignment.Stretch,
                Child = new Border
                {
                    Height = 1,
                    Background = BrushBorder,
                    HorizontalAlignment = HorizontalAlignment.Stretch
                }
            };
            return WrapStaticMenuChromeElement(lineHost, MenuKindSeparator, "");
        }

        private static MenuItem WrapStaticMenuChromeElement(Border innerBorder, string kindTag, string surfaceKey)
        {
            MenuItem mi = new MenuItem
            {
                Header = innerBorder,
                IsEnabled = false,
                Focusable = false,
                IsHitTestVisible = false,
                Padding = new Thickness(0),
                Margin = new Thickness(0),
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Stretch
            };
            mi.SetValue(MenuKindTagProperty, kindTag);
            if (!string.IsNullOrEmpty(surfaceKey))
            {
                mi.SetValue(MenuSurfaceKeyTagProperty, surfaceKey);
            }

            FrameworkElementFactory cp = new FrameworkElementFactory(typeof(ContentPresenter));
            cp.SetValue(ContentPresenter.ContentSourceProperty, "Header");
            cp.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Stretch);
            ControlTemplate tmpl = new ControlTemplate(typeof(MenuItem));
            tmpl.VisualTree = cp;
            mi.Template = tmpl;
            return mi;
        }

        public static MenuItem MakeBlueTeamMenuItem(string text, Brush fg, bool enabled, RoutedEventHandler onClick)
        {
            MenuItem mi = new MenuItem
            {
                Header = text,
                Foreground = enabled ? (fg ?? BrushTextPrimary) : BrushTextMuted,
                Background = Brushes.Transparent,
                BorderBrush = Brushes.Transparent,
                BorderThickness = new Thickness(1, 0, 1, 0),
                Margin = new Thickness(0),
                IsEnabled = enabled,
                HorizontalAlignment = HorizontalAlignment.Stretch,
                Cursor = enabled ? System.Windows.Input.Cursors.Hand : System.Windows.Input.Cursors.Arrow
            };
            mi.SetValue(MenuKindTagProperty, MenuKindItem);
            SetMenuCornerRadius(mi, new CornerRadius(0));
            if (onClick != null)
            {
                mi.Click += onClick;
            }

            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "ItemBd";
            bd.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            bd.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            bd.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            bd.SetBinding(Border.CornerRadiusProperty, new Binding
            {
                Path = new PropertyPath(MenuCornerRadiusProperty),
                RelativeSource = new RelativeSource(RelativeSourceMode.TemplatedParent)
            });
            bd.SetValue(Border.PaddingProperty, new Thickness(10, 5.5, 12, 5.5));
            bd.SetValue(FrameworkElement.MinHeightProperty, 29.0);

            FrameworkElementFactory tb = new FrameworkElementFactory(typeof(TextBlock));
            tb.SetValue(TextBlock.TextProperty, text);
            tb.SetValue(TextBlock.FontFamilyProperty, FontUi);
            tb.SetValue(TextBlock.FontSizeProperty, 11.5);
            tb.SetValue(TextBlock.FontWeightProperty, enabled ? FontWeights.SemiBold : FontWeights.Normal);
            tb.SetValue(TextBlock.ForegroundProperty, new TemplateBindingExtension(Control.ForegroundProperty));
            tb.SetValue(TextBlock.VerticalAlignmentProperty, VerticalAlignment.Center);
            tb.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            tb.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);
            tb.SetValue(FrameworkElement.MaxWidthProperty, 418.0);
            bd.AppendChild(tb);

            ControlTemplate tmpl = new ControlTemplate(typeof(MenuItem));
            tmpl.VisualTree = bd;

            if (enabled)
            {
                Trigger hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
                hover.Setters.Add(new Setter(Border.BackgroundProperty, BrushRowSelectBg, "ItemBd"));
                tmpl.Triggers.Add(hover);
            }

            mi.Template = tmpl;
            return mi;
        }

        public static MenuItem MakeBlueTeamSubMenu(string text, Brush fg)
        {
            MenuItem mi = new MenuItem
            {
                Header = text,
                Foreground = fg ?? BrushCyan,
                Background = Brushes.Transparent,
                BorderBrush = Brushes.Transparent,
                BorderThickness = new Thickness(1, 0, 1, 0),
                Margin = new Thickness(0),
                IsEnabled = true,
                HorizontalAlignment = HorizontalAlignment.Stretch,
                Cursor = System.Windows.Input.Cursors.Hand
            };
            mi.SetValue(MenuKindTagProperty, MenuKindSubMenu);
            SetMenuCornerRadius(mi, new CornerRadius(0));

            SurfaceResolvedBrushes subPal = SurfaceThemePalette.Resolve("sub.forensics.heatmaps");

            FrameworkElementFactory rootGrid = new FrameworkElementFactory(typeof(Grid));

            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "ItemBd";
            bd.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            bd.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            bd.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            bd.SetBinding(Border.CornerRadiusProperty, new Binding
            {
                Path = new PropertyPath(MenuCornerRadiusProperty),
                RelativeSource = new RelativeSource(RelativeSourceMode.TemplatedParent)
            });
            bd.SetValue(Border.PaddingProperty, new Thickness(10, 5.5, 10, 5.5));
            bd.SetValue(FrameworkElement.MinHeightProperty, 29.0);

            FrameworkElementFactory rowGrid = new FrameworkElementFactory(typeof(Grid));
            FrameworkElementFactory c0 = new FrameworkElementFactory(typeof(ColumnDefinition));
            c0.SetValue(ColumnDefinition.WidthProperty, new GridLength(1, GridUnitType.Star));
            FrameworkElementFactory c1 = new FrameworkElementFactory(typeof(ColumnDefinition));
            c1.SetValue(ColumnDefinition.WidthProperty, GridLength.Auto);
            rowGrid.AppendChild(c0);
            rowGrid.AppendChild(c1);

            FrameworkElementFactory tb = new FrameworkElementFactory(typeof(TextBlock));
            tb.SetValue(TextBlock.TextProperty, text);
            tb.SetValue(TextBlock.FontFamilyProperty, FontUi);
            tb.SetValue(TextBlock.FontSizeProperty, 11.5);
            tb.SetValue(TextBlock.FontWeightProperty, FontWeights.SemiBold);
            tb.SetValue(TextBlock.ForegroundProperty, new TemplateBindingExtension(Control.ForegroundProperty));
            tb.SetValue(TextBlock.VerticalAlignmentProperty, VerticalAlignment.Center);
            tb.SetValue(TextBlock.TextWrappingProperty, TextWrapping.NoWrap);
            tb.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);
            tb.SetValue(Grid.ColumnProperty, 0);
            rowGrid.AppendChild(tb);

            FrameworkElementFactory arrow = new FrameworkElementFactory(typeof(TextBlock));
            arrow.SetValue(TextBlock.TextProperty, "▸");
            arrow.SetValue(TextBlock.FontFamilyProperty, FontUi);
            arrow.SetValue(TextBlock.FontSizeProperty, 11.2);
            arrow.SetValue(TextBlock.FontWeightProperty, FontWeights.Bold);
            arrow.SetValue(TextBlock.ForegroundProperty, BrushTextPrimary);
            arrow.SetValue(TextBlock.VerticalAlignmentProperty, VerticalAlignment.Center);
            arrow.SetValue(FrameworkElement.MarginProperty, new Thickness(10, 0, 0, 0));
            arrow.SetValue(Grid.ColumnProperty, 1);
            rowGrid.AppendChild(arrow);

            bd.AppendChild(rowGrid);
            rootGrid.AppendChild(bd);

            FrameworkElementFactory popup = new FrameworkElementFactory(typeof(System.Windows.Controls.Primitives.Popup));
            popup.Name = "PART_Popup";
            popup.SetValue(System.Windows.Controls.Primitives.Popup.AllowsTransparencyProperty, true);
            popup.SetValue(System.Windows.Controls.Primitives.Popup.PlacementProperty, System.Windows.Controls.Primitives.PlacementMode.Right);
            popup.SetValue(System.Windows.Controls.Primitives.Popup.HorizontalOffsetProperty, 2.0);
            popup.SetValue(System.Windows.Controls.Primitives.Popup.VerticalOffsetProperty, -4.0);
            popup.SetValue(UIElement.FocusableProperty, false);
            popup.SetBinding(System.Windows.Controls.Primitives.Popup.IsOpenProperty, new Binding("IsSubmenuOpen")
            {
                RelativeSource = new RelativeSource(RelativeSourceMode.TemplatedParent)
            });

            FrameworkElementFactory popBorder = new FrameworkElementFactory(typeof(Border));
            popBorder.SetValue(Border.BackgroundProperty, subPal.MenuSectionBackground);
            popBorder.SetValue(Border.BorderBrushProperty, subPal.MenuSectionBorder);
            popBorder.SetValue(Border.BorderThicknessProperty, new Thickness(1.2));
            popBorder.SetValue(Border.CornerRadiusProperty, new CornerRadius(7));
            popBorder.SetValue(Border.PaddingProperty, new Thickness(5));
            popBorder.SetValue(FrameworkElement.MinWidthProperty, 265.0);
            popBorder.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 8, 8));
            popBorder.SetValue(UIElement.EffectProperty, new System.Windows.Media.Effects.DropShadowEffect
            {
                BlurRadius = 14,
                ShadowDepth = 3,
                Direction = 270,
                Opacity = 0.52,
                Color = Colors.Black
            });

            FrameworkElementFactory subStack = new FrameworkElementFactory(typeof(StackPanel));
            subStack.SetValue(Panel.IsItemsHostProperty, true);
            subStack.SetValue(System.Windows.Input.KeyboardNavigation.DirectionalNavigationProperty, System.Windows.Input.KeyboardNavigationMode.Cycle);
            popBorder.AppendChild(subStack);
            popup.AppendChild(popBorder);
            rootGrid.AppendChild(popup);

            ControlTemplate tmpl = new ControlTemplate(typeof(MenuItem));
            tmpl.VisualTree = rootGrid;

            Trigger hover = new Trigger { Property = MenuItem.IsHighlightedProperty, Value = true };
            hover.Setters.Add(new Setter(Border.BackgroundProperty, BrushRowSelectBg, "ItemBd"));
            tmpl.Triggers.Add(hover);

            Trigger mouseHover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            mouseHover.Setters.Add(new Setter(Border.BackgroundProperty, BrushRowSelectBg, "ItemBd"));
            tmpl.Triggers.Add(mouseHover);

            mi.Template = tmpl;
            return mi;
        }

        /// <summary>
        /// Walks a ContextMenu's items and applies cohesive, gently shaded colored section backgrounds,
        /// crisp section borders, live settings colors, and clean inter-section spacing.
        /// </summary>
        public static void FinalizeContextMenuSectionShading(ItemsControl menu)
        {
            if (menu == null || menu.Items == null || menu.Items.Count == 0) return;

            // 1. Hide redundant inter-section separators (those immediately preceding a Section Header or at start/end)
            int count = menu.Items.Count;
            for (int i = 0; i < count; i++)
            {
                MenuItem cur = menu.Items[i] as MenuItem;
                if (cur == null) continue;
                string kind = cur.GetValue(MenuKindTagProperty) as string;
                if (kind == MenuKindSeparator)
                {
                    bool nextIsSectionOrEnd = true;
                    for (int j = i + 1; j < count; j++)
                    {
                        MenuItem nxt = menu.Items[j] as MenuItem;
                        if (nxt == null) continue;
                        string nKind = nxt.GetValue(MenuKindTagProperty) as string;
                        if (nKind == MenuKindSeparator) continue;
                        nextIsSectionOrEnd = (nKind == MenuKindSection || nKind == MenuKindHeader);
                        break;
                    }
                    cur.Visibility = nextIsSectionOrEnd ? Visibility.Collapsed : Visibility.Visible;
                }
            }

            // 2. Refresh Header & Section Title live palettes and apply shaded backgrounds + rounded top/bottom caps to each section's items
            string activeSectionKey = "menu.utility";
            bool activeSectionHasHeader = false;
            List<MenuItem> currentRun = new List<MenuItem>();

            Action flushRun = delegate
            {
                if (currentRun.Count == 0) return;
                SurfaceResolvedBrushes secPal = SurfaceThemePalette.Resolve(activeSectionKey);
                for (int r = 0; r < currentRun.Count; r++)
                {
                    MenuItem item = currentRun[r];
                    string iKind = item.GetValue(MenuKindTagProperty) as string;
                    bool isFirst = (r == 0);
                    bool isLast = (r == currentRun.Count - 1);

                    if (iKind == MenuKindSeparator)
                    {
                        Border sepHost = item.Header as Border;
                        if (sepHost != null)
                        {
                            sepHost.Background = secPal.MenuSectionBackground;
                            sepHost.BorderBrush = secPal.MenuSectionBorder;
                            sepHost.BorderThickness = new Thickness(1, 0, 1, isLast ? 1 : 0);
                            Border innerLine = sepHost.Child as Border;
                            if (innerLine != null) innerLine.Background = secPal.MenuSectionBorder;
                        }
                    }
                    else
                    {
                        item.Background = secPal.MenuSectionBackground;
                        item.BorderBrush = secPal.MenuSectionBorder;
                        double topB = (!activeSectionHasHeader && isFirst) ? 1.0 : 0.0;
                        double botB = isLast ? 1.0 : 0.0;
                        item.BorderThickness = new Thickness(1, topB, 1, botB);

                        double tl = (!activeSectionHasHeader && isFirst) ? 6.0 : 0.0;
                        double bl = isLast ? 6.0 : 0.0;
                        SetMenuCornerRadius(item, new CornerRadius(tl, tl, bl, bl));
                        item.Margin = new Thickness(0, 0, 0, isLast ? 2 : 0);

                        if (iKind == MenuKindSubMenu && item.Items.Count > 0)
                        {
                            FinalizeSubMenuItemsShading(item);
                        }
                    }
                }
                currentRun.Clear();
            };

            bool firstSectionSeen = false;
            for (int i = 0; i < count; i++)
            {
                MenuItem mi = menu.Items[i] as MenuItem;
                if (mi == null || mi.Visibility == Visibility.Collapsed) continue;
                string kind = mi.GetValue(MenuKindTagProperty) as string;

                if (kind == MenuKindHeader)
                {
                    flushRun();
                    RefreshLiveHeaderColors(mi);
                }
                else if (kind == MenuKindSection)
                {
                    flushRun();
                    string sKey = (mi.GetValue(MenuSurfaceKeyTagProperty) as string) ?? "menu.utility";
                    RefreshLiveSectionHeaderColors(mi, sKey, firstSectionSeen);
                    firstSectionSeen = true;
                    activeSectionKey = sKey;
                    activeSectionHasHeader = true;
                }
                else if (kind == MenuKindItem || kind == MenuKindSubMenu || kind == MenuKindSeparator)
                {
                    currentRun.Add(mi);
                }
            }
            flushRun();
        }

        private static void FinalizeSubMenuItemsShading(MenuItem parentSubMenu)
        {
            if (parentSubMenu == null || parentSubMenu.Items.Count == 0) return;
            for (int i = 0; i < parentSubMenu.Items.Count; i++)
            {
                MenuItem child = parentSubMenu.Items[i] as MenuItem;
                if (child == null) continue;
                SetMenuCornerRadius(child, new CornerRadius(4));
                child.BorderThickness = new Thickness(1);
                child.BorderBrush = Brushes.Transparent;
                child.Background = Brushes.Transparent;
            }
        }

        private static void RefreshLiveHeaderColors(MenuItem headerItem)
        {
            Border hdr = headerItem != null ? (headerItem.Header as Border) : null;
            if (hdr == null) return;
            SurfaceResolvedBrushes pal = SurfaceThemePalette.Resolve("menu.header");
            hdr.Background = pal.MenuSectionHeaderBackground;
            hdr.BorderBrush = pal.MenuSectionBorder;
            Grid row = hdr.Child as Grid;
            if (row != null && row.Children.Count >= 2)
            {
                Border leftBar = row.Children[0] as Border;
                if (leftBar != null) leftBar.Background = pal.MenuSectionAccentBar;
                StackPanel sp = row.Children[1] as StackPanel;
                if (sp != null && sp.Children.Count >= 1)
                {
                    TextBlock t0 = sp.Children[0] as TextBlock;
                    if (t0 != null) t0.Foreground = pal.MenuSectionTitleForeground;
                    if (sp.Children.Count >= 2)
                    {
                        TextBlock t1 = sp.Children[1] as TextBlock;
                        if (t1 != null) t1.Foreground = BrushTextSecondary;
                    }
                }
            }
        }

        private static void RefreshLiveSectionHeaderColors(MenuItem sectionItem, string surfaceKey, bool addTopGap)
        {
            Border secHdr = sectionItem != null ? (sectionItem.Header as Border) : null;
            if (secHdr == null) return;
            SurfaceResolvedBrushes pal = SurfaceThemePalette.Resolve(surfaceKey);
            secHdr.Background = pal.MenuSectionHeaderBackground;
            secHdr.BorderBrush = pal.MenuSectionBorder;
            secHdr.Margin = new Thickness(0, addTopGap ? 5.0 : 1.0, 0, 0);
            Grid g = secHdr.Child as Grid;
            if (g != null && g.Children.Count >= 2)
            {
                Border pill = g.Children[0] as Border;
                if (pill != null) pill.Background = pal.MenuSectionAccentBar;
                TextBlock tb = g.Children[1] as TextBlock;
                if (tb != null) tb.Foreground = pal.MenuSectionTitleForeground;
            }
        }
        // Immutable design-time reference body size (strictly decoupled from mutable UserDisplaySettings.DefaultAppFontSize)
        private const double DesignRefBodyPx = 11.4;

        private static readonly DependencyProperty AuthoredFontScaleProperty =
            DependencyProperty.RegisterAttached("AuthoredFontScale", typeof(double), typeof(WidgetTheme), new PropertyMetadata(0.0));

        public static readonly DependencyProperty ExcludeFromAppFontScalingProperty =
            DependencyProperty.RegisterAttached("ExcludeFromAppFontScaling", typeof(bool), typeof(WidgetTheme), new PropertyMetadata(false));

        public static void SetExcludeFromAppFontScaling(DependencyObject obj, bool exclude)
        {
            if (obj != null) obj.SetValue(ExcludeFromAppFontScalingProperty, exclude);
        }

        public static bool GetExcludeFromAppFontScaling(DependencyObject obj)
        {
            return obj != null && (bool)obj.GetValue(ExcludeFromAppFontScalingProperty);
        }

        private static double GetOrCaptureAuthoredScale(DependencyObject obj, double currentFontSize)
        {
            double scale = (double)obj.GetValue(AuthoredFontScaleProperty);
            if (scale <= 0.01)
            {
                double baseSize = (double.IsNaN(currentFontSize) || currentFontSize <= 0) ? DesignRefBodyPx : currentFontSize;
                scale = baseSize / DesignRefBodyPx;
                if (scale < 0.95) scale = 0.95;
                if (scale > 1.75) scale = 1.75;
                obj.SetValue(AuthoredFontScaleProperty, scale);
            }
            return scale;
        }

        /// <summary>
        /// Applies the user's selected AppFontSize at true 1:1 physical scale across an entire workspace or window subtree,
        /// strictly respecting ExcludeFromAppFontScaling markers (e.g., Top Banner & Page Tab buttons).
        /// </summary>
        public static void ApplyAppFontSizeToSubtree(DependencyObject root, double targetAppPx)
        {
            if (root == null) return;
            double clampedHi = Math.Max(UserDisplaySettings.MinAppFontSize, UserDisplaySettings.MaxAppFontSize);
            double px = targetAppPx;
            if (px < UserDisplaySettings.MinAppFontSize) px = UserDisplaySettings.MinAppFontSize;
            if (px > clampedHi) px = clampedHi;

            System.Collections.Generic.HashSet<DependencyObject> visited = new System.Collections.Generic.HashSet<DependencyObject>();
            ApplyAppFontSizeRecursive(root, px, visited);
        }

        private static void ApplyAppFontSizeRecursive(
            DependencyObject node,
            double targetAppPx,
            System.Collections.Generic.HashSet<DependencyObject> visited)
        {
            if (node == null || !visited.Add(node)) return;
            if (GetExcludeFromAppFontScaling(node)) return;

            DataGrid dg = node as DataGrid;
            if (dg != null)
            {
                dg.FontSize = targetAppPx;
                dg.MinRowHeight = Math.Max(28.0, Math.Round(targetAppPx * 2.5));
                dg.ColumnHeaderStyle = BuildSortableColumnHeaderStyle(Math.Round(targetAppPx * 0.96, 1));
                return;
            }

            TextBlock tb = node as TextBlock;
            if (tb != null)
            {
                if (tb.Name != "UpArrow" && tb.Name != "DownArrow")
                {
                    double scale = GetOrCaptureAuthoredScale(tb, tb.FontSize);
                    tb.FontSize = Math.Round(targetAppPx * scale, 1);
                }
            }
            else
            {
                Control ctrl = node as Control;
                if (ctrl != null)
                {
                    double scale = GetOrCaptureAuthoredScale(ctrl, ctrl.FontSize);
                    ctrl.FontSize = Math.Round(targetAppPx * scale, 1);
                }
            }

            foreach (object childObj in LogicalTreeHelper.GetChildren(node))
            {
                DependencyObject logicalChild = childObj as DependencyObject;
                if (logicalChild != null)
                {
                    ApplyAppFontSizeRecursive(logicalChild, targetAppPx, visited);
                }
            }

            Visual vis = node as Visual;
            if (vis != null)
            {
                int vCount = VisualTreeHelper.GetChildrenCount(node);
                for (int i = 0; i < vCount; i++)
                {
                    DependencyObject vChild = VisualTreeHelper.GetChild(node, i);
                    if (vChild != null)
                    {
                        ApplyAppFontSizeRecursive(vChild, targetAppPx, visited);
                    }
                }
            }
        }

        public static void HardenTextInput(TextBox tb, int maxLength)
        {
            if (tb == null || maxLength <= 0) return;
            tb.MaxLength = maxLength;
            DataObject.AddPastingHandler(tb, delegate(object sender, DataObjectPastingEventArgs e)
            {
                try
                {
                    if (e.DataObject == null || !e.DataObject.GetDataPresent(DataFormats.UnicodeText, true))
                    {
                        return;
                    }
                    string raw = e.DataObject.GetData(DataFormats.UnicodeText, true) as string;
                    if (raw == null) return;

                    bool allowNl = tb.AcceptsReturn;
                    string clean = InputSecurityGuard.SanitizeBoundedText(raw, maxLength, allowNl);
                    if (!string.Equals(clean, raw, StringComparison.Ordinal))
                    {
                        DataObject safeObj = new DataObject();
                        safeObj.SetData(DataFormats.UnicodeText, clean);
                        safeObj.SetData(DataFormats.Text, clean);
                        e.DataObject = safeObj;
                    }
                }
                catch
                {
                    e.CancelCommand();
                }
            });
        }

        public static void HardenPasswordInput(PasswordBox pb, int maxLength)
        {
            if (pb == null || maxLength <= 0) return;
            pb.MaxLength = maxLength;
            DataObject.AddPastingHandler(pb, delegate(object sender, DataObjectPastingEventArgs e)
            {
                try
                {
                    if (e.DataObject == null || !e.DataObject.GetDataPresent(DataFormats.UnicodeText, true))
                    {
                        return;
                    }
                    string raw = e.DataObject.GetData(DataFormats.UnicodeText, true) as string;
                    string ctrlErr;
                    if (raw != null && (raw.Length > maxLength || InputSecurityGuard.ContainsDangerousControlOrBidi(raw, false, out ctrlErr)))
                    {
                        e.CancelCommand();
                    }
                }
                catch
                {
                    e.CancelCommand();
                }
            });
        }

        public static void OpenDirectoryInExplorerSafe(string dirPath)
        {
            if (string.IsNullOrWhiteSpace(dirPath)) return;
            try
            {
                string ctrlErr;
                if (InputSecurityGuard.ContainsDangerousControlOrBidi(dirPath, false, out ctrlErr)) return;
                string full = System.IO.Path.GetFullPath(dirPath);
                if (full.StartsWith(@"\\", StringComparison.Ordinal) || full.Contains(",")) return;
                if (!System.IO.Directory.Exists(full)) return;
                if ((System.IO.File.GetAttributes(full) & System.IO.FileAttributes.ReparsePoint) != 0) return;

                System.Diagnostics.ProcessStartInfo psi = new System.Diagnostics.ProcessStartInfo
                {
                    FileName = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"),
                    Arguments = InputSecurityGuard.EscapeWin32ArgToken(full, InputSecurityGuard.MaxPathInputLength),
                    UseShellExecute = false
                };
                System.Diagnostics.Process.Start(psi);
            }
            catch
            {
            }
        }

        // =====================================================================
        // ZERO-SHIFT STANDARD FORENSICS "TIMEFRAME:" DROPDOWN ROW (12h DEFAULT)
        // =====================================================================
        public sealed class StandardTimeframeComboItem
        {
            public string Key { get; set; }
            public string Label { get; set; }

            public override string ToString()
            {
                return Label ?? Key ?? "";
            }
        }

        private sealed class ForensicsTimeframeComboBinding
        {
            public ComboBox Combo;
            public bool SuppressEvents;
        }

        private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<object, ForensicsTimeframeComboBinding> _forensicsTimeframeCombos =
            new System.Runtime.CompilerServices.ConditionalWeakTable<object, ForensicsTimeframeComboBinding>();

        public static bool TryGetBoundForensicsTimeframeCombo(IDictionary<string, Button> key, out ComboBox combo)
        {
            combo = null;
            if (key == null) return false;
            ForensicsTimeframeComboBinding b;
            if (_forensicsTimeframeCombos.TryGetValue(key, out b) && b != null && b.Combo != null)
            {
                combo = b.Combo;
                return true;
            }
            return false;
        }

        public static DateTime ComputeRelativePresetStartDisp(UserDisplaySettings disp, string presetKey, DateTime endUtc)
        {
            DateTime endDisp = disp.ConvertUtcToDisplayZone(endUtc);
            if (string.Equals(presetKey, "1h", StringComparison.OrdinalIgnoreCase))
                return disp.ConvertUtcToDisplayZone(endUtc.AddHours(-1));
            if (string.Equals(presetKey, "3h", StringComparison.OrdinalIgnoreCase))
                return disp.ConvertUtcToDisplayZone(endUtc.AddHours(-3));
            if (string.Equals(presetKey, "6h", StringComparison.OrdinalIgnoreCase))
                return disp.ConvertUtcToDisplayZone(endUtc.AddHours(-6));
            if (string.Equals(presetKey, "12h", StringComparison.OrdinalIgnoreCase))
                return disp.ConvertUtcToDisplayZone(endUtc.AddHours(-12));
            if (string.Equals(presetKey, "Today", StringComparison.OrdinalIgnoreCase))
                return endDisp.Date;
            if (string.Equals(presetKey, "24h", StringComparison.OrdinalIgnoreCase))
                return disp.ConvertUtcToDisplayZone(endUtc.AddHours(-24));
            if (string.Equals(presetKey, "48h", StringComparison.OrdinalIgnoreCase))
                return disp.ConvertUtcToDisplayZone(endUtc.AddHours(-48));
            if (string.Equals(presetKey, "72h", StringComparison.OrdinalIgnoreCase))
                return disp.ConvertUtcToDisplayZone(endUtc.AddHours(-72));
            if (string.Equals(presetKey, "30d", StringComparison.OrdinalIgnoreCase))
                return endDisp.Date.AddDays(-29);
            if (string.Equals(presetKey, "90d", StringComparison.OrdinalIgnoreCase))
                return endDisp.Date.AddDays(-89);
            if (string.Equals(presetKey, "7d", StringComparison.OrdinalIgnoreCase))
                return endDisp.Date.AddDays(-6);
            return disp.ConvertUtcToDisplayZone(endUtc.AddHours(-12));
        }

        public static Grid CreateStandardForensicsTimeframeRow(
            IDictionary<string, Button> presetButtonsOut,
            Action<string> onPresetSelected,
            Action onApplyCustomClicked,
            FrameworkElement trailingRightControls,
            out TextBlock tzBadgeText,
            out TextBox fromDateBox,
            out TextBox fromTimeBox,
            out TextBox toDateBox,
            out TextBox toTimeBox)
        {
            Grid rowGrid = new Grid
            {
                Height = 28.0,
                MinHeight = 28.0,
                MaxHeight = 28.0,
                VerticalAlignment = VerticalAlignment.Center
            };
            rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            StackPanel leftStrip = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };

            Border tzPill = new Border
            {
                Background = BrushCrimsonDim,
                BorderBrush = BrushCrimsonBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Height = 24.0,
                MinWidth = 86.0,
                Padding = new Thickness(7, 0, 7, 0),
                Margin = new Thickness(0, 0, 8, 0),
                VerticalAlignment = VerticalAlignment.Center
            };
            tzBadgeText = MakeSingleLineText(
                UserDisplaySettings.Current.TimezoneShortBadge,
                9.8,
                FontWeights.Bold,
                BrushCrimsonBright,
                FontMono);
            tzBadgeText.HorizontalAlignment = HorizontalAlignment.Center;
            tzBadgeText.VerticalAlignment = VerticalAlignment.Center;
            tzPill.Child = tzBadgeText;
            leftStrip.Children.Add(tzPill);

            TextBlock tfLbl = MakeSingleLineText("Timeframe:", 10.8, FontWeights.SemiBold, BrushTextSecondary, FontUi);
            tfLbl.Margin = new Thickness(0, 0, 6, 0);
            tfLbl.VerticalAlignment = VerticalAlignment.Center;
            leftStrip.Children.Add(tfLbl);

            ComboBox tfCombo = MakeDarkComboBox(
                false,
                "Select timeframe window (12 Hours default) or Custom Range...");
            tfCombo.Width = 160.0;
            tfCombo.Height = 24.0;
            tfCombo.MinHeight = 24.0;
            tfCombo.Margin = new Thickness(0, 0, 4.0, 0);
            tfCombo.VerticalAlignment = VerticalAlignment.Center;

            StandardTimeframeComboItem[] presetItems = new StandardTimeframeComboItem[]
            {
                new StandardTimeframeComboItem { Key = "1h", Label = "1 Hour" },
                new StandardTimeframeComboItem { Key = "6h", Label = "6 Hours" },
                new StandardTimeframeComboItem { Key = "12h", Label = "12 Hours (Default)" },
                new StandardTimeframeComboItem { Key = "Today", Label = "Today" },
                new StandardTimeframeComboItem { Key = "24h", Label = "24 Hours" },
                new StandardTimeframeComboItem { Key = "48h", Label = "48 Hours" },
                new StandardTimeframeComboItem { Key = "72h", Label = "72 Hours" },
                new StandardTimeframeComboItem { Key = "7d", Label = "7 Days" },
                new StandardTimeframeComboItem { Key = "30d", Label = "30 Days" },
                new StandardTimeframeComboItem { Key = "90d", Label = "90 Days" },
                new StandardTimeframeComboItem { Key = "All", Label = "All Recorded" },
                new StandardTimeframeComboItem { Key = "Custom", Label = "Custom Range..." }
            };
            for (int i = 0; i < presetItems.Length; i++)
            {
                tfCombo.Items.Add(presetItems[i]);
            }
            tfCombo.SelectedIndex = 2; // 12 Hours (Default)

            ForensicsTimeframeComboBinding binding = new ForensicsTimeframeComboBinding { Combo = tfCombo };
            if (presetButtonsOut != null)
            {
                _forensicsTimeframeCombos.Remove(presetButtonsOut);
                _forensicsTimeframeCombos.Add(presetButtonsOut, binding);
            }

            tfCombo.SelectionChanged += delegate
            {
                if (binding.SuppressEvents) return;
                StandardTimeframeComboItem sel = tfCombo.SelectedItem as StandardTimeframeComboItem;
                if (sel == null || string.IsNullOrEmpty(sel.Key)) return;
                if (string.Equals(sel.Key, "Custom", StringComparison.OrdinalIgnoreCase)) return;
                if (onPresetSelected != null) onPresetSelected(sel.Key);
            };
            leftStrip.Children.Add(tfCombo);

            TextBlock fromLbl = MakeSingleLineText("From:", 10.6, FontWeights.SemiBold, BrushTextMuted, FontUi);
            fromLbl.Margin = new Thickness(7, 0, 4, 0);
            fromLbl.VerticalAlignment = VerticalAlignment.Center;
            leftStrip.Children.Add(fromLbl);

            fromDateBox = MakeStandardTimeframeInputBox(
                98.0,
                "Start date (" + UserDisplaySettings.Current.TimezoneShortBadge + ", e.g. " + UserDisplaySettings.Current.FormatDate(DateTime.UtcNow) + ")",
                onApplyCustomClicked);
            leftStrip.Children.Add(fromDateBox);

            TextBlock fromTimeLbl = MakeSingleLineText("Time:", 10.6, FontWeights.SemiBold, BrushTextMuted, FontUi);
            fromTimeLbl.Margin = new Thickness(5, 0, 4, 0);
            fromTimeLbl.VerticalAlignment = VerticalAlignment.Center;
            leftStrip.Children.Add(fromTimeLbl);

            fromTimeBox = MakeStandardTimeframeInputBox(
                72.0,
                "Start time (" + UserDisplaySettings.Current.TimezoneShortBadge + ", HH:MM or HH:MM:SS)",
                onApplyCustomClicked);
            leftStrip.Children.Add(fromTimeBox);

            TextBlock arrow = MakeSingleLineText("→", 11.4, FontWeights.Bold, BrushTextMuted, FontMono);
            arrow.Margin = new Thickness(6, 0, 6, 0);
            arrow.VerticalAlignment = VerticalAlignment.Center;
            leftStrip.Children.Add(arrow);

            TextBlock toLbl = MakeSingleLineText("To:", 10.6, FontWeights.SemiBold, BrushTextMuted, FontUi);
            toLbl.Margin = new Thickness(0, 0, 4, 0);
            toLbl.VerticalAlignment = VerticalAlignment.Center;
            leftStrip.Children.Add(toLbl);

            toDateBox = MakeStandardTimeframeInputBox(
                98.0,
                "End date (" + UserDisplaySettings.Current.TimezoneShortBadge + ", e.g. " + UserDisplaySettings.Current.FormatDate(DateTime.UtcNow) + ")",
                onApplyCustomClicked);
            leftStrip.Children.Add(toDateBox);

            TextBlock toTimeLbl = MakeSingleLineText("Time:", 10.6, FontWeights.SemiBold, BrushTextMuted, FontUi);
            toTimeLbl.Margin = new Thickness(5, 0, 4, 0);
            toTimeLbl.VerticalAlignment = VerticalAlignment.Center;
            leftStrip.Children.Add(toTimeLbl);

            toTimeBox = MakeStandardTimeframeInputBox(
                72.0,
                "End time (" + UserDisplaySettings.Current.TimezoneShortBadge + ", HH:MM or HH:MM:SS)",
                onApplyCustomClicked);
            leftStrip.Children.Add(toTimeBox);

            Button applyBtn = MakeTacticalButton("Apply", BrushCrimsonBright, BrushCrimsonDim, BrushCrimsonBright, new Thickness(9, 2, 9, 2));
            applyBtn.Height = 24.0;
            applyBtn.MinHeight = 24.0;
            applyBtn.Margin = new Thickness(6, 0, 0, 0);
            applyBtn.VerticalAlignment = VerticalAlignment.Center;
            applyBtn.ToolTip = "Apply custom From..To Date & Time timeframe";
            applyBtn.Click += delegate
            {
                if (onApplyCustomClicked != null) onApplyCustomClicked();
            };
            leftStrip.Children.Add(applyBtn);

            Grid.SetColumn(leftStrip, 0);
            rowGrid.Children.Add(leftStrip);

            if (trailingRightControls != null)
            {
                trailingRightControls.VerticalAlignment = VerticalAlignment.Center;
                Grid.SetColumn(trailingRightControls, 1);
                rowGrid.Children.Add(trailingRightControls);
            }

            return rowGrid;
        }

        private static TextBox MakeStandardTimeframeInputBox(double width, string tooltip, Action onEnter)
        {
            TextBox tb = new TextBox
            {
                Width = width,
                Height = 24.0,
                MinHeight = 24.0,
                MaxHeight = 24.0,
                Margin = new Thickness(0),
                Background = BrushInputBg,
                Foreground = BrushTextPrimary,
                CaretBrush = BrushCrimsonBright,
                BorderBrush = BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(5, 1.5, 5, 1.5),
                FontFamily = FontMono,
                FontSize = 11.0,
                VerticalAlignment = VerticalAlignment.Center,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = tooltip
            };
            HardenTextInput(tb, 32);
            tb.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Enter)
                {
                    e.Handled = true;
                    if (onEnter != null) onEnter();
                }
            };
            return tb;
        }

        public static void SyncForensicsTimeframePresets(IDictionary<string, Button> presetBtns, string activePreset)
        {
            if (presetBtns == null) return;
            ForensicsTimeframeComboBinding binding;
            if (_forensicsTimeframeCombos.TryGetValue(presetBtns, out binding) && binding != null && binding.Combo != null)
            {
                binding.SuppressEvents = true;
                try
                {
                    string target = string.IsNullOrWhiteSpace(activePreset) ? "12h" : activePreset.Trim();
                    int matchIdx = -1;
                    for (int i = 0; i < binding.Combo.Items.Count; i++)
                    {
                        StandardTimeframeComboItem item = binding.Combo.Items[i] as StandardTimeframeComboItem;
                        if (item != null && string.Equals(item.Key, target, StringComparison.OrdinalIgnoreCase))
                        {
                            matchIdx = i;
                            break;
                        }
                    }
                    if (matchIdx < 0)
                    {
                        for (int i = 0; i < binding.Combo.Items.Count; i++)
                        {
                            StandardTimeframeComboItem item = binding.Combo.Items[i] as StandardTimeframeComboItem;
                            if (item != null && string.Equals(item.Key, "Custom", StringComparison.OrdinalIgnoreCase))
                            {
                                matchIdx = i;
                                break;
                            }
                        }
                    }
                    if (matchIdx >= 0 && binding.Combo.SelectedIndex != matchIdx)
                    {
                        binding.Combo.SelectedIndex = matchIdx;
                    }
                }
                finally
                {
                    binding.SuppressEvents = false;
                }
            }
            foreach (KeyValuePair<string, Button> kv in presetBtns)
            {
                bool active = string.Equals(kv.Key, activePreset, StringComparison.OrdinalIgnoreCase);
                Button styled = active
                    ? MakeTacticalButton(kv.Key, BrushCrimsonBright, BrushCrimsonDim, BrushCrimsonBright, new Thickness(7.5, 2, 7.5, 2))
                    : MakeTacticalButton(kv.Key, BrushTextSecondary, BrushCardAltBg, BrushBorder, new Thickness(7.5, 2, 7.5, 2));
                kv.Value.Template = styled.Template;
                kv.Value.Foreground = active ? BrushCrimsonBright : BrushTextSecondary;
            }
        }

        // =====================================================================
        // OBSTACLE-AVOIDING CURVED BEZIER & EDGE-LABEL ROUTER
        // Guarantees connection curves & labels NEVER pass behind unrelated cards!
        // =====================================================================
        public static PathGeometry BuildObstacleAvoidingEdgeGeometry(
            Rect fromR,
            Rect toR,
            IList<Rect> unrelatedObstacles,
            IList<Rect> existingLabelBoxes,
            bool preferHorizontalPorts,
            int portSpreadHint,
            string labelText,
            out Point endAnchorPt,
            out Vector endTipDir,
            out Point labelAnchorPt)
        {
            Point fromC = new Point(fromR.Left + (fromR.Width * 0.5), fromR.Top + (fromR.Height * 0.5));
            Point toC = new Point(toR.Left + (toR.Width * 0.5), toR.Top + (toR.Height * 0.5));

            Point startPt;
            Point endPt;
            Point c1;
            Point c2;

            double portFan = ClampSafe(portSpreadHint * 9.0, -24.0, 24.0);

            if (preferHorizontalPorts)
            {
                bool goRight = toC.X >= fromC.X;
                double dyShiftFrom = ClampSafe((toC.Y - fromC.Y) * 0.16 + portFan, -(fromR.Height * 0.30), fromR.Height * 0.30);
                double dyShiftTo = ClampSafe((fromC.Y - toC.Y) * 0.16 - portFan, -(toR.Height * 0.30), toR.Height * 0.30);
                startPt = new Point(goRight ? fromR.Right : fromR.Left, fromC.Y + dyShiftFrom);
                endPt = new Point(goRight ? toR.Left : toR.Right, toC.Y + dyShiftTo);
                double ctrl = Math.Max(42.0, Math.Abs(endPt.X - startPt.X) * 0.42);
                c1 = new Point(startPt.X + (goRight ? ctrl : -ctrl), startPt.Y);
                c2 = new Point(endPt.X + (goRight ? -ctrl : ctrl), endPt.Y);
            }
            else
            {
                bool goDown = toC.Y >= fromC.Y;
                double dxShiftFrom = ClampSafe((toC.X - fromC.X) * 0.18 + portFan, -(fromR.Width * 0.34), fromR.Width * 0.34);
                double dxShiftTo = ClampSafe((fromC.X - toC.X) * 0.18 - portFan, -(toR.Width * 0.34), toR.Width * 0.34);
                startPt = new Point(fromC.X + dxShiftFrom, goDown ? fromR.Bottom : fromR.Top);
                endPt = new Point(toC.X + dxShiftTo, goDown ? toR.Top : toR.Bottom);
                double ctrl = Math.Max(34.0, Math.Abs(endPt.Y - startPt.Y) * 0.45);
                c1 = new Point(startPt.X, startPt.Y + (goDown ? ctrl : -ctrl));
                c2 = new Point(endPt.X, endPt.Y + (goDown ? -ctrl : ctrl));
            }

            // Tight 6.5px visible background-color clearance around unrelated cards:
            // curves can glide right next to other cards without glitching, while NEVER passing behind any card!
            const double ObstacleGapPx = 6.5;
            List<Rect> inflatedObs = new List<Rect>();
            if (unrelatedObstacles != null)
            {
                for (int i = 0; i < unrelatedObstacles.Count; i++)
                {
                    Rect r = unrelatedObstacles[i];
                    if (r.Width > 1.0 && r.Height > 1.0)
                    {
                        inflatedObs.Add(new Rect(
                            r.Left - ObstacleGapPx,
                            r.Top - ObstacleGapPx,
                            r.Width + (ObstacleGapPx * 2.0),
                            r.Height + (ObstacleGapPx * 2.0)));
                    }
                }
            }

            // Inner self-interiors (shrunk slightly from ports so curves never loop back through their own source/target cards)
            Rect selfFromInner = new Rect(fromR.Left + 4.0, fromR.Top + 4.0, Math.Max(2.0, fromR.Width - 8.0), Math.Max(2.0, fromR.Height - 8.0));
            Rect selfToInner = new Rect(toR.Left + 4.0, toR.Top + 4.0, Math.Max(2.0, toR.Width - 8.0), Math.Max(2.0, toR.Height - 8.0));

            Point[] directPts = SampleSingleCubic(startPt, c1, c2, endPt, 56);
            int directHits = CountPolylineObstacleHits(directPts, inflatedObs, selfFromInner, selfToInner);

            Point[] bestSamples = directPts;
            PathGeometry bestGeom = null;
            Vector bestEndDir = endPt - c2;

            if (directHits == 0)
            {
                PathFigure fig = new PathFigure { StartPoint = startPt, IsClosed = false };
                fig.Segments.Add(new BezierSegment(c1, c2, endPt, true));
                bestGeom = new PathGeometry();
                bestGeom.Figures.Add(fig);
            }
            else
            {
                Vector chord = endPt - startPt;
                double chordLen = Math.Max(24.0, chord.Length);
                Vector unitChord = chord / chordLen;
                Vector unitNormal = new Vector(-unitChord.Y, unitChord.X);
                Point midChord = new Point((startPt.X + endPt.X) * 0.5, (startPt.Y + endPt.Y) * 0.5);

                // Compute centroid of blocking cards to smoothly bow away from the obstacle center without sudden side-flips
                Rect hitHull = Rect.Empty;
                double sumObsCx = 0.0;
                double sumObsCy = 0.0;
                int hitObsCount = 0;
                for (int i = 0; i < inflatedObs.Count; i++)
                {
                    if (PolylineHitsRect(directPts, inflatedObs[i], false))
                    {
                        if (hitHull.IsEmpty) hitHull = inflatedObs[i];
                        else hitHull.Union(inflatedObs[i]);
                        sumObsCx += inflatedObs[i].Left + (inflatedObs[i].Width * 0.5);
                        sumObsCy += inflatedObs[i].Top + (inflatedObs[i].Height * 0.5);
                        hitObsCount++;
                    }
                }
                if (hitHull.IsEmpty)
                {
                    hitHull = new Rect(Math.Min(startPt.X, endPt.X), Math.Min(startPt.Y, endPt.Y), Math.Max(10.0, Math.Abs(endPt.X - startPt.X)), Math.Max(10.0, Math.Abs(endPt.Y - startPt.Y)));
                }

                double preferredSign = 1.0;
                if (hitObsCount > 0)
                {
                    Point obsCentroid = new Point(sumObsCx / hitObsCount, sumObsCy / hitObsCount);
                    double sideDot = ((obsCentroid.X - midChord.X) * unitNormal.X) + ((obsCentroid.Y - midChord.Y) * unitNormal.Y);
                    preferredSign = sideDot > 0.0 ? -1.0 : 1.0;
                }

                // Stage 1: Smooth single-cubic control-point bow deflections (smallest nudge that clears the 6.5px gap wins -> zero jumping!)
                bool solvedBySmoothBow = false;
                double[] bowSteps = new double[] { 10.0, 18.0, 28.0, 40.0, 55.0, 74.0, 96.0, 122.0, 152.0, 188.0 };
                double[] signs = new double[] { preferredSign, -preferredSign };
                for (int b = 0; b < bowSteps.Length && !solvedBySmoothBow; b++)
                {
                    for (int sIdx = 0; sIdx < signs.Length; sIdx++)
                    {
                        Vector bowVec = unitNormal * (bowSteps[b] * signs[sIdx]);
                        Point bc1 = c1 + bowVec;
                        Point bc2 = c2 + bowVec;
                        Point[] bPts = SampleSingleCubic(startPt, bc1, bc2, endPt, 56);
                        if (CountPolylineObstacleHits(bPts, inflatedObs, selfFromInner, selfToInner) == 0)
                        {
                            bestSamples = bPts;
                            bestEndDir = endPt - bc2;
                            PathFigure fig = new PathFigure { StartPoint = startPt, IsClosed = false };
                            fig.Segments.Add(new BezierSegment(bc1, bc2, endPt, true));
                            bestGeom = new PathGeometry();
                            bestGeom.Figures.Add(fig);
                            solvedBySmoothBow = true;
                            break;
                        }
                    }
                }

                // Stage 2: Smooth C1 two-segment & three-segment corridor detours when a wide card wall blocks single-cubic bowing
                if (!solvedBySmoothBow)
                {
                    List<Point> candidateWaypoints = new List<Point>();
                    double[] margins = new double[] { 10.0, 22.0, 38.0, 62.0, 94.0, 136.0, 190.0, 260.0 };
                    for (int m = 0; m < margins.Length; m++)
                    {
                        double mg = margins[m];
                        candidateWaypoints.Add(new Point(midChord.X, hitHull.Top - mg));
                        candidateWaypoints.Add(new Point(midChord.X, hitHull.Bottom + mg));
                        candidateWaypoints.Add(new Point(hitHull.Left - mg, midChord.Y));
                        candidateWaypoints.Add(new Point(hitHull.Right + mg, midChord.Y));
                        double bow = mg + 22.0;
                        candidateWaypoints.Add(midChord + (unitNormal * (bow * preferredSign)));
                        candidateWaypoints.Add(midChord - (unitNormal * (bow * preferredSign)));
                        candidateWaypoints.Add(new Point(hitHull.Left - mg, hitHull.Top - mg));
                        candidateWaypoints.Add(new Point(hitHull.Right + mg, hitHull.Top - mg));
                        candidateWaypoints.Add(new Point(hitHull.Left - mg, hitHull.Bottom + mg));
                        candidateWaypoints.Add(new Point(hitHull.Right + mg, hitHull.Bottom + mg));
                    }

                    int bestHits = int.MaxValue;
                    double bestScore = double.MaxValue;

                    for (int w = 0; w < candidateWaypoints.Count; w++)
                    {
                        Point wp = candidateWaypoints[w];
                        Point seg1C1, seg1C2, seg2C1, seg2C2;
                        BuildSmoothTwoSegmentControls(startPt, wp, endPt, preferHorizontalPorts, unitChord, chordLen, out seg1C1, out seg1C2, out seg2C1, out seg2C2);

                        Point[] pts = SampleTwoSegmentCubic(startPt, seg1C1, seg1C2, wp, seg2C1, seg2C2, endPt, 32);
                        int hits = CountPolylineObstacleHits(pts, inflatedObs, selfFromInner, selfToInner);
                        double arcLen = ComputePolylineLength(pts);

                        if (hits < bestHits || (hits == bestHits && arcLen < bestScore))
                        {
                            bestHits = hits;
                            bestScore = arcLen;
                            bestSamples = pts;
                            bestEndDir = endPt - seg2C2;

                            PathFigure fig = new PathFigure { StartPoint = startPt, IsClosed = false };
                            fig.Segments.Add(new BezierSegment(seg1C1, seg1C2, wp, true));
                            fig.Segments.Add(new BezierSegment(seg2C1, seg2C2, endPt, true));
                            bestGeom = new PathGeometry();
                            bestGeom.Figures.Add(fig);
                        }
                    }

                    if (bestHits > 0 && inflatedObs.Count > 0)
                    {
                        Rect allObsHull = hitHull;
                        for (int i = 0; i < inflatedObs.Count; i++)
                        {
                            if (PolylineHitsRect(bestSamples, inflatedObs[i], false))
                                allObsHull.Union(inflatedObs[i]);
                        }
                        double q1X = startPt.X + (endPt.X - startPt.X) * 0.30;
                        double q2X = startPt.X + (endPt.X - startPt.X) * 0.70;
                        double q1Y = startPt.Y + (endPt.Y - startPt.Y) * 0.30;
                        double q2Y = startPt.Y + (endPt.Y - startPt.Y) * 0.70;

                        double[] outerPads = new double[] { 14.0, 36.0, 74.0, 130.0, 210.0 };
                        for (int p = 0; p < outerPads.Length; p++)
                        {
                            double op = outerPads[p];
                            Point[][] pairs = new Point[][]
                            {
                                new Point[] { new Point(q1X, allObsHull.Top - op), new Point(q2X, allObsHull.Top - op) },
                                new Point[] { new Point(q1X, allObsHull.Bottom + op), new Point(q2X, allObsHull.Bottom + op) },
                                new Point[] { new Point(allObsHull.Left - op, q1Y), new Point(allObsHull.Left - op, q2Y) },
                                new Point[] { new Point(allObsHull.Right + op, q1Y), new Point(allObsHull.Right + op, q2Y) }
                            };
                            for (int pr = 0; pr < pairs.Length; pr++)
                            {
                                Point w1 = pairs[pr][0];
                                Point w2 = pairs[pr][1];
                                Vector tan = unitChord * Math.Min(90.0, chordLen * 0.18);
                                Point aC1 = startPt + ((w1 - startPt) * 0.45);
                                Point aC2 = w1 - tan;
                                Point bC1 = w1 + tan;
                                Point bC2 = w2 - tan;
                                Point cC1 = w2 + tan;
                                Point cC2 = endPt + ((w2 - endPt) * 0.45);

                                Point[] s1 = SampleSingleCubic(startPt, aC1, aC2, w1, 20);
                                Point[] s2 = SampleSingleCubic(w1, bC1, bC2, w2, 20);
                                Point[] s3 = SampleSingleCubic(w2, cC1, cC2, endPt, 20);
                                Point[] combined = CombineThreePolylines(s1, s2, s3);

                                int hits = CountPolylineObstacleHits(combined, inflatedObs, selfFromInner, selfToInner);
                                double arcLen = ComputePolylineLength(combined);
                                if (hits < bestHits || (hits == bestHits && arcLen < bestScore))
                                {
                                    bestHits = hits;
                                    bestScore = arcLen;
                                    bestSamples = combined;
                                    bestEndDir = endPt - cC2;

                                    PathFigure fig = new PathFigure { StartPoint = startPt, IsClosed = false };
                                    fig.Segments.Add(new BezierSegment(aC1, aC2, w1, true));
                                    fig.Segments.Add(new BezierSegment(bC1, bC2, w2, true));
                                    fig.Segments.Add(new BezierSegment(cC1, cC2, endPt, true));
                                    bestGeom = new PathGeometry();
                                    bestGeom.Figures.Add(fig);
                                }
                            }
                        }
                    }
                }
            }

            endAnchorPt = endPt;
            if (bestEndDir.Length < 0.5) bestEndDir = endPt - startPt;
            endTipDir = bestEndDir;

            // Pick a clean label anchor point along bestSamples that avoids every card AND already-placed edge labels
            labelAnchorPt = PickCleanEdgeLabelAnchor(bestSamples, fromR, toR, inflatedObs, existingLabelBoxes, labelText);
            return bestGeom;
        }

        private static void BuildSmoothTwoSegmentControls(
            Point startPt,
            Point wp,
            Point endPt,
            bool preferHorizontalPorts,
            Vector unitChord,
            double chordLen,
            out Point seg1C1,
            out Point seg1C2,
            out Point seg2C1,
            out Point seg2C2)
        {
            Vector tanDir = endPt - startPt;
            if (tanDir.Length < 1.0) tanDir = new Vector(1.0, 0.0);
            else tanDir.Normalize();

            double d1 = Math.Max(20.0, (wp - startPt).Length);
            double d2 = Math.Max(20.0, (endPt - wp).Length);
            double tanMag1 = Math.Min(130.0, d1 * 0.36);
            double tanMag2 = Math.Min(130.0, d2 * 0.36);

            if (preferHorizontalPorts)
            {
                double go1 = wp.X >= startPt.X ? 1.0 : -1.0;
                double go2 = endPt.X >= wp.X ? 1.0 : -1.0;
                seg1C1 = new Point(startPt.X + go1 * Math.Min(110.0, d1 * 0.38), startPt.Y + (wp.Y - startPt.Y) * 0.16);
                seg2C2 = new Point(endPt.X - go2 * Math.Min(110.0, d2 * 0.38), endPt.Y + (wp.Y - endPt.Y) * 0.16);
            }
            else
            {
                double go1 = wp.Y >= startPt.Y ? 1.0 : -1.0;
                double go2 = endPt.Y >= wp.Y ? 1.0 : -1.0;
                seg1C1 = new Point(startPt.X + (wp.X - startPt.X) * 0.16, startPt.Y + go1 * Math.Min(95.0, d1 * 0.38));
                seg2C2 = new Point(endPt.X + (wp.X - endPt.X) * 0.16, endPt.Y - go2 * Math.Min(95.0, d2 * 0.38));
            }

            seg1C2 = wp - (tanDir * tanMag1);
            seg2C1 = wp + (tanDir * tanMag2);
        }

        private static Point PickCleanEdgeLabelAnchor(
            Point[] samples,
            Rect fromR,
            Rect toR,
            IList<Rect> inflatedObstacles,
            IList<Rect> existingLabelBoxes,
            string labelText)
        {
            if (samples == null || samples.Length == 0)
            {
                return new Point((fromR.Left + toR.Left) * 0.5, (fromR.Top + toR.Top) * 0.5);
            }
            if (string.IsNullOrEmpty(labelText))
            {
                return samples[samples.Length / 2];
            }

            double estW = Math.Max(64.0, (labelText.Length * 6.4) + 18.0);
            double estH = 22.0;

            double[] candidateFracs = new double[] { 0.50, 0.42, 0.58, 0.34, 0.66, 0.26, 0.74, 0.20, 0.80 };
            Point bestPt = samples[samples.Length / 2];
            int bestPenalty = int.MaxValue;

            Rect fromPad = new Rect(fromR.Left - 6.0, fromR.Top - 6.0, fromR.Width + 12.0, fromR.Height + 12.0);
            Rect toPad = new Rect(toR.Left - 6.0, toR.Top - 6.0, toR.Width + 12.0, toR.Height + 12.0);

            for (int f = 0; f < candidateFracs.Length; f++)
            {
                int idx = (int)Math.Round(ClampSafe(candidateFracs[f] * (samples.Length - 1), 1, Math.Max(1, samples.Length - 2)));
                Point pt = samples[idx];
                Rect box = new Rect(pt.X - (estW * 0.5), pt.Y - (estH * 0.5), estW, estH);

                int penalty = 0;
                if (box.IntersectsWith(fromPad)) penalty += 50;
                if (box.IntersectsWith(toPad)) penalty += 50;
                if (inflatedObstacles != null)
                {
                    for (int i = 0; i < inflatedObstacles.Count; i++)
                    {
                        if (box.IntersectsWith(inflatedObstacles[i])) penalty += 100;
                    }
                }
                if (existingLabelBoxes != null)
                {
                    for (int i = 0; i < existingLabelBoxes.Count; i++)
                    {
                        if (box.IntersectsWith(existingLabelBoxes[i])) penalty += 35;
                    }
                }

                if (penalty < bestPenalty)
                {
                    bestPenalty = penalty;
                    bestPt = pt;
                    if (penalty == 0) break;
                }
            }

            if (existingLabelBoxes != null)
            {
                existingLabelBoxes.Add(new Rect(bestPt.X - (estW * 0.5) - 3.0, bestPt.Y - (estH * 0.5) - 3.0, estW + 6.0, estH + 6.0));
            }
            return bestPt;
        }

        private static Point[] SampleSingleCubic(Point p0, Point p1, Point p2, Point p3, int steps)
        {
            int n = Math.Max(8, steps);
            Point[] arr = new Point[n + 1];
            for (int i = 0; i <= n; i++)
            {
                double t = i / (double)n;
                double u = 1.0 - t;
                double tt = t * t;
                double uu = u * u;
                double uuu = uu * u;
                double ttt = tt * t;
                arr[i] = new Point(
                    (uuu * p0.X) + (3.0 * uu * t * p1.X) + (3.0 * u * tt * p2.X) + (ttt * p3.X),
                    (uuu * p0.Y) + (3.0 * uu * t * p1.Y) + (3.0 * u * tt * p2.Y) + (ttt * p3.Y));
            }
            return arr;
        }

        private static Point[] SampleTwoSegmentCubic(Point p0, Point c1, Point c2, Point mid, Point d1, Point d2, Point p3, int stepsEach)
        {
            Point[] a = SampleSingleCubic(p0, c1, c2, mid, stepsEach);
            Point[] b = SampleSingleCubic(mid, d1, d2, p3, stepsEach);
            Point[] res = new Point[a.Length + b.Length - 1];
            Array.Copy(a, 0, res, 0, a.Length);
            Array.Copy(b, 1, res, a.Length, b.Length - 1);
            return res;
        }

        private static Point[] CombineThreePolylines(Point[] a, Point[] b, Point[] c)
        {
            Point[] res = new Point[a.Length + b.Length + c.Length - 2];
            Array.Copy(a, 0, res, 0, a.Length);
            Array.Copy(b, 1, res, a.Length, b.Length - 1);
            Array.Copy(c, 1, res, a.Length + b.Length - 1, c.Length - 1);
            return res;
        }

        private static double ComputePolylineLength(Point[] pts)
        {
            if (pts == null || pts.Length < 2) return 0.0;
            double sum = 0.0;
            for (int i = 1; i < pts.Length; i++)
            {
                sum += (pts[i] - pts[i - 1]).Length;
            }
            return sum;
        }

        private static int CountPolylineObstacleHits(Point[] pts, IList<Rect> obstacles, Rect selfFromInner, Rect selfToInner)
        {
            if (pts == null || pts.Length < 2) return 0;
            int hits = 0;
            if (obstacles != null)
            {
                for (int o = 0; o < obstacles.Count; o++)
                {
                    if (PolylineHitsRect(pts, obstacles[o], false)) hits += 4;
                }
            }
            // Also penalize curves that double back through their own source or destination card interior
            int midStart = Math.Max(2, pts.Length / 6);
            int midEnd = Math.Min(pts.Length - 2, pts.Length - (pts.Length / 6));
            for (int i = midStart; i < midEnd; i++)
            {
                if (selfFromInner.Contains(pts[i]) || selfToInner.Contains(pts[i]))
                {
                    hits += 2;
                    break;
                }
            }
            return hits;
        }

        private static bool PolylineHitsRect(Point[] pts, Rect rect, bool skipEnds)
        {
            if (pts == null || pts.Length < 2) return false;
            int start = skipEnds ? 1 : 0;
            int end = skipEnds ? pts.Length - 2 : pts.Length - 1;
            for (int i = start; i <= end; i++)
            {
                if (rect.Contains(pts[i])) return true;
                if (i < end)
                {
                    if (SegmentIntersectsRect(pts[i], pts[i + 1], rect)) return true;
                }
            }
            return false;
        }

        public static bool SegmentIntersectsRect(Point a, Point b, Rect rect)
        {
            if (rect.Contains(a) || rect.Contains(b)) return true;
            if (Math.Max(a.X, b.X) < rect.Left || Math.Min(a.X, b.X) > rect.Right ||
                Math.Max(a.Y, b.Y) < rect.Top || Math.Min(a.Y, b.Y) > rect.Bottom)
            {
                return false;
            }
            double dx = b.X - a.X;
            double dy = b.Y - a.Y;
            double t0 = 0.0;
            double t1 = 1.0;

            double[] p = new double[] { -dx, dx, -dy, dy };
            double[] q = new double[] { a.X - rect.Left, rect.Right - a.X, a.Y - rect.Top, rect.Bottom - a.Y };
            for (int k = 0; k < 4; k++)
            {
                if (Math.Abs(p[k]) < 1e-9)
                {
                    if (q[k] < 0.0) return false;
                }
                else
                {
                    double r = q[k] / p[k];
                    if (p[k] < 0.0)
                    {
                        if (r > t1) return false;
                        if (r > t0) t0 = r;
                    }
                    else
                    {
                        if (r < t0) return false;
                        if (r < t1) t1 = r;
                    }
                }
            }
            return t0 <= t1;
        }

        // =====================================================================
        // UNIFIED FORENSICS MAP PNG SCREENSHOT AUTO-SAVE ENGINE
        // =====================================================================
        public static string SanitizeFileSlug(string rawTag, string fallback)
        {
            string src = string.IsNullOrWhiteSpace(rawTag) ? (fallback ?? "ForensicsMap") : rawTag.Trim();
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < src.Length && sb.Length < 34; i++)
            {
                char ch = src[i];
                if (char.IsLetterOrDigit(ch) || ch == '-' || ch == '_')
                {
                    sb.Append(ch);
                }
                else if (ch == ' ' || ch == '.' || ch == ':')
                {
                    if (sb.Length > 0 && sb[sb.Length - 1] != '-') sb.Append('-');
                }
            }
            string cleaned = sb.ToString().Trim('-');
            return string.IsNullOrEmpty(cleaned) ? (fallback ?? "ForensicsMap") : cleaned;
        }

        public static RenderTargetBitmap RenderElementToPngBitmap(FrameworkElement target)
        {
            if (target == null) return null;
            target.UpdateLayout();
            int w = Math.Max(320, (int)Math.Ceiling(target.ActualWidth));
            int h = Math.Max(220, (int)Math.Ceiling(target.ActualHeight));
            if (w > 7680) w = 7680;
            if (h > 4320) h = 4320;

            RenderTargetBitmap rtb = new RenderTargetBitmap(w, h, 96, 96, PixelFormats.Pbgra32);
            DrawingVisual dv = new DrawingVisual();
            using (DrawingContext dc = dv.RenderOpen())
            {
                dc.DrawRectangle(BrushWindowBg, null, new Rect(0, 0, w, h));
                VisualBrush vb = new VisualBrush(target)
                {
                    Stretch = Stretch.None,
                    AlignmentX = AlignmentX.Left,
                    AlignmentY = AlignmentY.Top
                };
                dc.DrawRectangle(vb, null, new Rect(0, 0, w, h));
            }
            rtb.Render(dv);
            rtb.Freeze();
            return rtb;
        }

        public static bool CaptureElementToPngFile(FrameworkElement target, string outputPngPath, out string validatedPath, out string error)
        {
            validatedPath = null;
            error = null;
            if (target == null)
            {
                error = "Display map visual is not loaded yet.";
                return false;
            }
            if (!InputSecurityGuard.TryValidateSafeLocalOutputFile(outputPngPath, null, new string[] { ".png" }, out validatedPath, out error))
            {
                return false;
            }
            try
            {
                RenderTargetBitmap rtb = RenderElementToPngBitmap(target);
                if (rtb == null)
                {
                    error = "Unable to render display map bitmap.";
                    return false;
                }
                string dir = System.IO.Path.GetDirectoryName(validatedPath);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }
                PngBitmapEncoder enc = new PngBitmapEncoder();
                enc.Frames.Add(BitmapFrame.Create(rtb));
                using (FileStream fs = new FileStream(validatedPath, FileMode.Create, FileAccess.Write))
                {
                    enc.Save(fs);
                }
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        private static Window ResolveActiveDialogOwnerWindow(Window candidateOwner, DependencyObject fallbackVisual)
        {
            Window win = candidateOwner;
            if (win == null && fallbackVisual != null)
            {
                try { win = Window.GetWindow(fallbackVisual); } catch { }
            }
            if ((win == null || !win.IsLoaded) && Application.Current != null)
            {
                try
                {
                    Window main = Application.Current.MainWindow;
                    if (main != null && main.IsLoaded && main.IsVisible)
                    {
                        win = main;
                    }
                }
                catch { }
            }
            return win;
        }

        private static IntPtr ResolveWindowHwnd(Window win)
        {
            if (win == null) return IntPtr.Zero;
            try
            {
                return new WindowInteropHelper(win).Handle;
            }
            catch
            {
                return IntPtr.Zero;
            }
        }

        public static string PromptForScreenshotSaveFolder(Window ownerWindow, string currentDir)
        {
            return PromptForScreenshotSaveFolder(ownerWindow, currentDir, true);
        }

        private static string PromptForScreenshotSaveFolder(Window ownerWindow, string currentDir, bool persistImmediately)
        {
            Window resolvedOwner = ResolveActiveDialogOwnerWindow(ownerWindow, null);
            IntPtr hwnd = ResolveWindowHwnd(resolvedOwner);
            string chosen = NativeExplorerFolderPicker.ShowSelectFolderDialog(
                hwnd,
                "Select Folder to Auto-Save WinSecurePC Forensics Screenshots (.png)",
                currentDir);

            if (!string.IsNullOrWhiteSpace(chosen) && Directory.Exists(chosen))
            {
                string cleanDir = chosen.Trim();
                if (persistImmediately)
                {
                    UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                    {
                        s.ScreenshotSaveDirectory = cleanDir;
                    }, false);
                }
                return cleanDir;
            }
            return null;
        }

        public static string AutoSaveForensicMapScreenshotInteractive(
            FrameworkElement visualTarget,
            Window ownerWindow,
            string mapSlug,
            Action<string> notifyStatus,
            bool forceChooseFolder)
        {
            if (visualTarget == null)
            {
                if (notifyStatus != null) notifyStatus("Screenshot unavailable: map surface not active.");
                return null;
            }

            Window resolvedOwner = ResolveActiveDialogOwnerWindow(ownerWindow, visualTarget);
            string targetDir = (UserDisplaySettings.Current.ScreenshotSaveDirectory ?? "").Trim();
            bool promptedForFolder = false;
            if (forceChooseFolder || string.IsNullOrEmpty(targetDir) || !Directory.Exists(targetDir))
            {
                string pickedDir = PromptForScreenshotSaveFolder(resolvedOwner, targetDir, false);
                if (string.IsNullOrEmpty(pickedDir))
                {
                    return null;
                }
                targetDir = pickedDir;
                promptedForFolder = true;
            }

            string slug = SanitizeFileSlug(mapSlug, "Forensics");
            string fileName = string.Format("WinSecurePC-{0}-{1}.png", slug, DateTime.Now.ToString("yyyyMMdd-HHmmss"));
            string candidatePath = System.IO.Path.Combine(targetDir, fileName);
            int suffix = 1;
            while (File.Exists(candidatePath) && suffix < 50)
            {
                fileName = string.Format("WinSecurePC-{0}-{1}-{2}.png", slug, DateTime.Now.ToString("yyyyMMdd-HHmmss"), suffix);
                candidatePath = System.IO.Path.Combine(targetDir, fileName);
                suffix++;
            }

            string savedPath;
            string err;
            if (!CaptureElementToPngFile(visualTarget, candidatePath, out savedPath, out err))
            {
                if (notifyStatus != null) notifyStatus("Screenshot save blocked: " + (err ?? "Invalid output path"));
                return null;
            }

            if (promptedForFolder)
            {
                string persistedDir = targetDir;
                UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                {
                    s.ScreenshotSaveDirectory = persistedDir;
                }, false);
            }

            if (notifyStatus != null)
            {
                notifyStatus("Auto-saved PNG screenshot -> " + savedPath + "  (Right-click 📷 Screenshot to change folder or Save As...)");
            }
            return savedPath;
        }

        public static string SaveForensicMapScreenshotAsInteractive(
            FrameworkElement visualTarget,
            Window ownerWindow,
            string mapSlug,
            Action<string> notifyStatus)
        {
            if (visualTarget == null) return null;
            Window resolvedOwner = ResolveActiveDialogOwnerWindow(ownerWindow, visualTarget);
            string slug = SanitizeFileSlug(mapSlug, "Forensics");
            string curDir = NativeExplorerFolderPicker.ResolveDefaultInitialDirectory(
                UserDisplaySettings.Current.ScreenshotSaveDirectory);

            SaveFileDialog dlg = new SaveFileDialog
            {
                Title = "Save Forensics Display Map Screenshot (.png)",
                Filter = "PNG Image (*.png)|*.png",
                DefaultExt = ".png",
                AddExtension = true,
                OverwritePrompt = true,
                FileName = string.Format("WinSecurePC-{0}-{1}.png", slug, DateTime.Now.ToString("yyyyMMdd-HHmmss"))
            };
            if (!string.IsNullOrEmpty(curDir) && Directory.Exists(curDir))
            {
                dlg.InitialDirectory = curDir;
            }

            bool? ok = (resolvedOwner != null && resolvedOwner.IsVisible) ? dlg.ShowDialog(resolvedOwner) : dlg.ShowDialog();
            if (ok != true || string.IsNullOrEmpty(dlg.FileName)) return null;

            string savedPath;
            string err;
            if (!CaptureElementToPngFile(visualTarget, dlg.FileName, out savedPath, out err))
            {
                if (notifyStatus != null) notifyStatus("Screenshot save blocked: " + (err ?? "Invalid output path"));
                return null;
            }

            string chosenDir = System.IO.Path.GetDirectoryName(savedPath);
            if (!string.IsNullOrEmpty(chosenDir) && Directory.Exists(chosenDir))
            {
                UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                {
                    s.ScreenshotSaveDirectory = chosenDir;
                }, false);
            }

            if (notifyStatus != null)
            {
                notifyStatus("Saved PNG screenshot -> " + savedPath);
            }
            return savedPath;
        }

        public static Button MakeForensicScreenshotButton(
            Func<FrameworkElement> targetResolver,
            Func<Window> ownerResolver,
            Func<string> slugResolver,
            Action<string> notifyStatus,
            Thickness padding)
        {
            Button btn = MakeTacticalButton("📷 Screenshot", BrushCyan, BrushCyanDim, BrushCyan, padding);
            btn.MinHeight = 22;
            btn.ToolTip = "Auto-save PNG screenshot of this display map to your desired folder\n(First click opens Windows Explorer folder picker · Right-click to change folder or Save As...)";
            btn.Click += delegate
            {
                FrameworkElement el = targetResolver != null ? targetResolver() : null;
                Window win = Window.GetWindow(btn) ?? (ownerResolver != null ? ownerResolver() : null);
                string slug = slugResolver != null ? slugResolver() : "ForensicsMap";
                AutoSaveForensicMapScreenshotInteractive(el, win, slug, notifyStatus, false);
            };

            btn.MouseRightButtonUp += delegate(object sender, MouseButtonEventArgs e)
            {
                e.Handled = true;
                Window btnWin = Window.GetWindow(btn) ?? (ownerResolver != null ? ownerResolver() : null);
                ContextMenu cm = MakeBlueTeamContextMenu();
                cm.Items.Add(MakeBlueTeamMenuItem("📷 Auto-Save PNG Now", BrushEmerald, true, delegate
                {
                    AutoSaveForensicMapScreenshotInteractive(
                        targetResolver != null ? targetResolver() : null,
                        btnWin,
                        slugResolver != null ? slugResolver() : "ForensicsMap",
                        notifyStatus,
                        false);
                }));
                cm.Items.Add(MakeBlueTeamMenuItem("📁 Choose Desired Auto-Save Folder...", BrushCyan, true, delegate
                {
                    AutoSaveForensicMapScreenshotInteractive(
                        targetResolver != null ? targetResolver() : null,
                        btnWin,
                        slugResolver != null ? slugResolver() : "ForensicsMap",
                        notifyStatus,
                        true);
                }));
                cm.Items.Add(MakeBlueTeamMenuItem("💾 Save PNG Screenshot As...", BrushTextPrimary, true, delegate
                {
                    SaveForensicMapScreenshotAsInteractive(
                        targetResolver != null ? targetResolver() : null,
                        btnWin,
                        slugResolver != null ? slugResolver() : "ForensicsMap",
                        notifyStatus);
                }));
                string curDir = (UserDisplaySettings.Current.ScreenshotSaveDirectory ?? "").Trim();
                cm.Items.Add(MakeBlueTeamMenuSeparator());
                cm.Items.Add(MakeBlueTeamMenuItem(
                    !string.IsNullOrEmpty(curDir) ? ("📂 Open Saved Folder (" + curDir + ")") : "📂 Open Saved Folder (Not set yet)",
                    BrushTextSecondary,
                    !string.IsNullOrEmpty(curDir) && Directory.Exists(curDir),
                    delegate { OpenDirectoryInExplorerSafe(curDir); }));
                cm.PlacementTarget = btn;
                cm.Placement = PlacementMode.Bottom;
                cm.IsOpen = true;
            };
            return btn;
        }

        // ============================================================================================
        // UNIVERSAL PER-TABLE "EDIT COLUMNS" VISIBILITY MANAGER & PERSISTED POPUP CHECKLIST (v6.2.1)
        // ============================================================================================

        public static string GetTablePersistenceKey(DataGrid grid)
        {
            if (grid == null) return "";
            return (grid.GetValue(TablePersistenceKeyProperty) as string) ?? "";
        }

        public static string GetColumnCleanDisplayTitle(DataGridColumn col, int colIndex)
        {
            if (col != null && col.Header != null)
            {
                string rawStr = col.Header as string;
                if (rawStr != null)
                {
                    string trimmed = rawStr.Trim();
                    if (!string.IsNullOrEmpty(trimmed)) return trimmed;
                }
                TextBlock tb = col.Header as TextBlock;
                if (tb != null && !string.IsNullOrWhiteSpace(tb.Text))
                {
                    return tb.Text.Trim();
                }
                ContentControl cc = col.Header as ContentControl;
                if (cc != null && cc.Content != null)
                {
                    string ccStr = cc.Content.ToString().Trim();
                    if (!string.IsNullOrEmpty(ccStr)) return ccStr;
                }
                if (!(col.Header is DependencyObject))
                {
                    string gen = col.Header.ToString().Trim();
                    if (!string.IsNullOrEmpty(gen)) return gen;
                }
            }

            if (col is DataGridCheckBoxColumn)
            {
                return "Select / Checkbox";
            }
            if (col != null && !string.IsNullOrWhiteSpace(col.SortMemberPath))
            {
                return col.SortMemberPath.Trim();
            }
            DataGridBoundColumn bound = col as DataGridBoundColumn;
            if (bound != null)
            {
                Binding b = bound.Binding as Binding;
                if (b != null && b.Path != null && !string.IsNullOrWhiteSpace(b.Path.Path))
                {
                    return b.Path.Path.Trim();
                }
            }
            return "Action / Column #" + (colIndex + 1).ToString(CultureInfo.InvariantCulture);
        }

        public static string GetStableColumnToken(DataGridColumn col, int colIndex)
        {
            string title = GetColumnCleanDisplayTitle(col, colIndex);
            return colIndex.ToString(CultureInfo.InvariantCulture) + "|" + title;
        }

        private static bool MatchesSavedHiddenToken(List<string> savedHidden, DataGridColumn col, int colIndex)
        {
            if (savedHidden == null || savedHidden.Count == 0) return false;
            string exactToken = GetStableColumnToken(col, colIndex);
            string titleOnly = GetColumnCleanDisplayTitle(col, colIndex);
            for (int i = 0; i < savedHidden.Count; i++)
            {
                string s = savedHidden[i];
                if (string.IsNullOrEmpty(s)) continue;
                if (string.Equals(s, exactToken, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(s, titleOnly, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static void EnsureOriginalColumnWidthsRecorded(DataGrid grid)
        {
            if (grid == null || grid.Columns.Count == 0) return;
            List<DataGridLength> existing = grid.GetValue(TableOriginalColWidthsProperty) as List<DataGridLength>;
            if (existing != null && existing.Count == grid.Columns.Count) return;

            List<DataGridLength> widths = new List<DataGridLength>(grid.Columns.Count);
            for (int i = 0; i < grid.Columns.Count; i++)
            {
                widths.Add(grid.Columns[i].Width);
            }
            grid.SetValue(TableOriginalColWidthsProperty, widths);
        }

        private static void EnsureAtLeastOneStarColumnVisible(DataGrid grid)
        {
            if (grid == null || grid.Columns.Count == 0) return;
            EnsureOriginalColumnWidthsRecorded(grid);
            List<DataGridLength> origWidths = grid.GetValue(TableOriginalColWidthsProperty) as List<DataGridLength>;
            int prevFallbackIdx = (int)grid.GetValue(TableFallbackStarColIndexProperty);
            if (prevFallbackIdx >= 0 && prevFallbackIdx < grid.Columns.Count && origWidths != null && prevFallbackIdx < origWidths.Count)
            {
                grid.Columns[prevFallbackIdx].Width = origWidths[prevFallbackIdx];
            }
            grid.SetValue(TableFallbackStarColIndexProperty, -1);

            bool anyOriginalStar = false;
            bool anyVisibleStar = false;
            int bestCandidateIdx = -1;

            for (int i = 0; i < grid.Columns.Count; i++)
            {
                DataGridColumn col = grid.Columns[i];
                if (origWidths != null && i < origWidths.Count && origWidths[i].IsStar)
                {
                    anyOriginalStar = true;
                }
                if (col.Visibility != Visibility.Visible) continue;
                if (col.Width.IsStar)
                {
                    anyVisibleStar = true;
                }
                if (!(col is DataGridCheckBoxColumn))
                {
                    bestCandidateIdx = i;
                }
                else if (bestCandidateIdx < 0)
                {
                    bestCandidateIdx = i;
                }
            }

            if (anyOriginalStar && !anyVisibleStar && bestCandidateIdx >= 0)
            {
                grid.Columns[bestCandidateIdx].Width = new DataGridLength(1.0, DataGridLengthUnitType.Star);
                grid.SetValue(TableFallbackStarColIndexProperty, bestCandidateIdx);
            }
        }

        public static int CountVisibleTableColumns(DataGrid grid)
        {
            if (grid == null) return 0;
            int vis = 0;
            for (int i = 0; i < grid.Columns.Count; i++)
            {
                if (grid.Columns[i].Visibility == Visibility.Visible) vis++;
            }
            return vis;
        }

        public static void RegisterTableColumnManager(DataGrid grid, string tablePersistenceKey)
        {
            if (grid == null) return;
            if (!string.IsNullOrWhiteSpace(tablePersistenceKey))
            {
                grid.SetValue(TablePersistenceKeyProperty, tablePersistenceKey.Trim());
            }

            if (!(bool)grid.GetValue(TableColumnHeaderHookedProperty))
            {
                grid.SetValue(TableColumnHeaderHookedProperty, true);
                grid.Loaded += delegate
                {
                    ApplyPersistedColumnVisibility(grid);
                };
                grid.MouseRightButtonUp += delegate(object sender, MouseButtonEventArgs e)
                {
                    DependencyObject dep = e.OriginalSource as DependencyObject;
                    DataGridColumnHeader hdr = null;
                    while (dep != null && !ReferenceEquals(dep, grid))
                    {
                        hdr = dep as DataGridColumnHeader;
                        if (hdr != null) break;
                        if (dep is DataGridRow || dep is DataGridCell) return;
                        dep = VisualTreeHelper.GetParent(dep);
                    }
                    if (hdr != null)
                    {
                        e.Handled = true;
                        Action<string> notice = grid.GetValue(GridCopyNoticeHandlerProperty) as Action<string>;
                        OpenEditColumnsPopup(hdr, grid, notice);
                    }
                };
            }

            if (grid.Columns.Count > 0)
            {
                ApplyPersistedColumnVisibility(grid);
            }
        }

        public static void ApplyPersistedColumnVisibility(DataGrid grid)
        {
            if (grid == null || grid.Columns.Count == 0) return;
            EnsureOriginalColumnWidthsRecorded(grid);
            string key = GetTablePersistenceKey(grid);
            List<string> hidden = !string.IsNullOrEmpty(key)
                ? UserDisplaySettings.Current.GetHiddenTableColumns(key)
                : new List<string>();

            int visibleCount = 0;
            for (int i = 0; i < grid.Columns.Count; i++)
            {
                bool hide = MatchesSavedHiddenToken(hidden, grid.Columns[i], i);
                grid.Columns[i].Visibility = hide ? Visibility.Collapsed : Visibility.Visible;
                if (!hide) visibleCount++;
            }

            // Anti-blank lockout guard: never allow 0 visible columns even if settings JSON was externally edited
            if (visibleCount == 0 && grid.Columns.Count > 0)
            {
                grid.Columns[0].Visibility = Visibility.Visible;
            }
            EnsureAtLeastOneStarColumnVisible(grid);
        }

        private static void PersistCurrentHiddenColumnsForGrid(DataGrid grid)
        {
            if (grid == null) return;
            string key = GetTablePersistenceKey(grid);
            if (string.IsNullOrEmpty(key)) return;

            List<string> hidden = new List<string>();
            for (int i = 0; i < grid.Columns.Count; i++)
            {
                if (grid.Columns[i].Visibility != Visibility.Visible)
                {
                    hidden.Add(GetStableColumnToken(grid.Columns[i], i));
                }
            }
            UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
            {
                s.SetHiddenTableColumns(key, hidden);
            }, false);
        }

        public static bool SetTableColumnVisible(DataGrid grid, int colIndex, bool isVisible, bool persist, out string rejectReason)
        {
            rejectReason = "";
            if (grid == null || colIndex < 0 || colIndex >= grid.Columns.Count)
            {
                rejectReason = "Invalid column index.";
                return false;
            }
            EnsureOriginalColumnWidthsRecorded(grid);
            DataGridColumn target = grid.Columns[colIndex];
            bool currentlyVis = (target.Visibility == Visibility.Visible);
            if (currentlyVis == isVisible) return true;

            if (!isVisible && CountVisibleTableColumns(grid) <= 1)
            {
                rejectReason = "At least 1 column must remain visible in the table.";
                return false;
            }

            target.Visibility = isVisible ? Visibility.Visible : Visibility.Collapsed;
            EnsureAtLeastOneStarColumnVisible(grid);
            if (persist)
            {
                PersistCurrentHiddenColumnsForGrid(grid);
            }
            return true;
        }

        public static void ShowAllTableColumns(DataGrid grid, bool persist)
        {
            if (grid == null || grid.Columns.Count == 0) return;
            EnsureOriginalColumnWidthsRecorded(grid);
            List<DataGridLength> origWidths = grid.GetValue(TableOriginalColWidthsProperty) as List<DataGridLength>;
            for (int i = 0; i < grid.Columns.Count; i++)
            {
                grid.Columns[i].Visibility = Visibility.Visible;
                if (origWidths != null && i < origWidths.Count)
                {
                    grid.Columns[i].Width = origWidths[i];
                }
            }
            grid.SetValue(TableFallbackStarColIndexProperty, -1);
            if (persist)
            {
                PersistCurrentHiddenColumnsForGrid(grid);
            }
        }

        public static Button MakeEditColumnsButton(
            DataGrid grid,
            string tablePersistenceKey,
            Action<string> notifyStatus,
            Thickness padding)
        {
            if (grid != null)
            {
                RegisterTableColumnManager(grid, tablePersistenceKey);
            }
            return MakeEditColumnsButton(delegate { return grid; }, notifyStatus, padding);
        }

        public static Button MakeEditColumnsButton(
            Func<DataGrid> gridResolver,
            Action<string> notifyStatus,
            Thickness padding)
        {
            SolidColorBrush royalBorder = new SolidColorBrush(Color.FromRgb(124, 58, 237));
            royalBorder.Freeze();
            SolidColorBrush royalAccent = new SolidColorBrush(Color.FromRgb(196, 181, 253));
            royalAccent.Freeze();

            Button btn = MakeTacticalButton("⊞ Edit Columns", royalAccent, BrushCardAltBg, royalBorder, padding);
            btn.MinHeight = 24;
            btn.FontSize = 11.0;
            btn.ToolTip = "Show or hide individual columns for this table (persisted across restarts)";
            btn.Click += delegate
            {
                DataGrid targetGrid = gridResolver != null ? gridResolver() : null;
                if (targetGrid == null || targetGrid.Columns.Count == 0)
                {
                    if (notifyStatus != null)
                    {
                        notifyStatus("Open a table view first to edit its visible columns.");
                    }
                    return;
                }
                OpenEditColumnsPopup(btn, targetGrid, notifyStatus);
            };
            return btn;
        }

        public static Popup OpenEditColumnsPopup(UIElement placementTarget, DataGrid grid, Action<string> notifyStatus)
        {
            if (grid == null || grid.Columns.Count == 0) return null;
            ApplyPersistedColumnVisibility(grid);

            SolidColorBrush royalFrame = new SolidColorBrush(Color.FromRgb(124, 58, 237));
            royalFrame.Freeze();
            SolidColorBrush popupBg = new SolidColorBrush(Color.FromRgb(11, 17, 32));
            popupBg.Freeze();
            SolidColorBrush hdrBg = new SolidColorBrush(Color.FromRgb(17, 25, 44));
            hdrBg.Freeze();
            SolidColorBrush rowHoverBg = new SolidColorBrush(Color.FromRgb(23, 35, 62));
            rowHoverBg.Freeze();

            Popup pop = new Popup
            {
                PlacementTarget = placementTarget ?? (UIElement)grid,
                Placement = PlacementMode.Bottom,
                StaysOpen = false,
                AllowsTransparency = true,
                PopupAnimation = PopupAnimation.Fade
            };

            Border outer = new Border
            {
                Background = popupBg,
                BorderBrush = royalFrame,
                BorderThickness = new Thickness(1.5),
                CornerRadius = new CornerRadius(7),
                MinWidth = 256,
                MaxWidth = 340,
                Padding = new Thickness(0)
            };

            Grid layout = new Grid();
            layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            // Row 0: Header with visible count + Show All button
            Border hdrBorder = new Border
            {
                Background = hdrBg,
                BorderBrush = BrushBorder,
                BorderThickness = new Thickness(0, 0, 0, 1),
                CornerRadius = new CornerRadius(6, 6, 0, 0),
                Padding = new Thickness(10, 7, 8, 7)
            };
            Grid hdrGrid = new Grid();
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel titleSp = new StackPanel();
            titleSp.Children.Add(MakeSingleLineText("⊞ EDIT TABLE COLUMNS", 10.6, FontWeights.Bold, BrushCyan, FontMono));
            TextBlock countSub = MakeSingleLineText(
                CountVisibleTableColumns(grid).ToString(CultureInfo.InvariantCulture) + " of " + grid.Columns.Count.ToString(CultureInfo.InvariantCulture) + " columns displayed",
                9.8,
                FontWeights.SemiBold,
                BrushTextSecondary,
                FontUi);
            countSub.Margin = new Thickness(0, 1, 0, 0);
            titleSp.Children.Add(countSub);
            Grid.SetColumn(titleSp, 0);
            hdrGrid.Children.Add(titleSp);

            List<CheckBox> checkBoxes = new List<CheckBox>(grid.Columns.Count);
            bool suppressChecks = false;

            Action syncCheckBoxesAndCount = delegate
            {
                suppressChecks = true;
                try
                {
                    for (int i = 0; i < checkBoxes.Count && i < grid.Columns.Count; i++)
                    {
                        checkBoxes[i].IsChecked = (grid.Columns[i].Visibility == Visibility.Visible);
                    }
                    countSub.Text = CountVisibleTableColumns(grid).ToString(CultureInfo.InvariantCulture) +
                                    " of " + grid.Columns.Count.ToString(CultureInfo.InvariantCulture) + " columns displayed";
                }
                finally
                {
                    suppressChecks = false;
                }
            };

            Button showAllBtn = MakeTacticalButton("✓ Show All", BrushEmerald, BrushEmeraldDim, BrushEmerald, new Thickness(8, 2.5, 8, 2.5));
            showAllBtn.MinHeight = 23;
            showAllBtn.FontSize = 10.4;
            showAllBtn.Margin = new Thickness(8, 0, 0, 0);
            showAllBtn.ToolTip = "Restore all hidden columns in this table";
            showAllBtn.Click += delegate
            {
                ShowAllTableColumns(grid, true);
                syncCheckBoxesAndCount();
                if (notifyStatus != null)
                {
                    notifyStatus("Restored all " + grid.Columns.Count.ToString(CultureInfo.InvariantCulture) + " columns for active table.");
                }
            };
            Grid.SetColumn(showAllBtn, 1);
            hdrGrid.Children.Add(showAllBtn);
            hdrBorder.Child = hdrGrid;
            Grid.SetRow(hdrBorder, 0);
            layout.Children.Add(hdrBorder);

            // Row 1: Scrollable column checklist
            ScrollViewer sv = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                MaxHeight = 305,
                Padding = new Thickness(6, 5, 6, 5)
            };
            StackPanel listPanel = new StackPanel();

            TextBlock footerHint = MakeSingleLineText(
                "Uncheck any column to hide it from display.",
                9.6,
                FontWeights.Normal,
                BrushTextMuted,
                FontUi);

            for (int c = 0; c < grid.Columns.Count; c++)
            {
                int capturedIdx = c;
                string colLabel = GetColumnCleanDisplayTitle(grid.Columns[c], c);
                Border rowBd = new Border
                {
                    Background = Brushes.Transparent,
                    CornerRadius = new CornerRadius(4),
                    Padding = new Thickness(6, 3.5, 6, 3.5),
                    Margin = new Thickness(0, 1, 0, 1)
                };
                rowBd.MouseEnter += delegate { rowBd.Background = rowHoverBg; };
                rowBd.MouseLeave += delegate { rowBd.Background = Brushes.Transparent; };

                CheckBox cb = MakeColoredCheckBox(
                    colLabel,
                    BrushCyan,
                    BrushCyanDim,
                    BrushSoftWhite);
                cb.IsChecked = (grid.Columns[c].Visibility == Visibility.Visible);
                cb.HorizontalAlignment = HorizontalAlignment.Stretch;
                cb.Click += delegate
                {
                    if (suppressChecks) return;
                    bool wantVisible = (cb.IsChecked == true);
                    string reject;
                    if (!SetTableColumnVisible(grid, capturedIdx, wantVisible, true, out reject))
                    {
                        syncCheckBoxesAndCount();
                        footerHint.Text = reject;
                        footerHint.Foreground = BrushAmberBright;
                        if (notifyStatus != null) notifyStatus(reject);
                        return;
                    }
                    footerHint.Text = (wantVisible ? "Shown: " : "Hidden: ") + colLabel;
                    footerHint.Foreground = wantVisible ? BrushEmerald : BrushTextSecondary;
                    syncCheckBoxesAndCount();
                    if (notifyStatus != null)
                    {
                        notifyStatus((wantVisible ? "Displayed column '" : "Hidden column '") + colLabel + "' (" +
                                     CountVisibleTableColumns(grid).ToString(CultureInfo.InvariantCulture) + "/" +
                                     grid.Columns.Count.ToString(CultureInfo.InvariantCulture) + " visible).");
                    }
                };
                checkBoxes.Add(cb);
                rowBd.Child = cb;
                listPanel.Children.Add(rowBd);
            }

            sv.Content = listPanel;
            Grid.SetRow(sv, 1);
            layout.Children.Add(sv);

            // Row 2: Subtle status / close bar
            Border footBorder = new Border
            {
                Background = hdrBg,
                BorderBrush = BrushBorder,
                BorderThickness = new Thickness(0, 1, 0, 0),
                CornerRadius = new CornerRadius(0, 0, 6, 6),
                Padding = new Thickness(10, 5, 8, 5)
            };
            Grid footGrid = new Grid();
            footGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            footGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            Grid.SetColumn(footerHint, 0);
            footGrid.Children.Add(footerHint);

            Button doneBtn = MakeTacticalButton("Done", BrushTextSecondary, BrushCardAltBg, BrushBorder, new Thickness(8, 2, 8, 2));
            doneBtn.MinHeight = 21;
            doneBtn.FontSize = 10.2;
            doneBtn.Margin = new Thickness(6, 0, 0, 0);
            doneBtn.Click += delegate { pop.IsOpen = false; };
            Grid.SetColumn(doneBtn, 1);
            footGrid.Children.Add(doneBtn);

            footBorder.Child = footGrid;
            Grid.SetRow(footBorder, 2);
            layout.Children.Add(footBorder);

            outer.Child = layout;
            pop.Child = outer;
            pop.IsOpen = true;
            return pop;
        }

        /// <summary>
        /// Builds a sleek, narrow (34px) dark-themed row selection CheckBox column ("✓") at column 0
        /// so centralized firewall action bars above each table can act on 1, several, or all rows without
        /// repeating per-row Firewall buttons.
        /// </summary>
        public static DataGridTemplateColumn BuildRowSelectionCheckBoxColumn(Action<object, bool> onRowCheckedChanged)
        {
            ControlTemplate cbTemplate = BuildCompactGridRowCheckBoxTemplate();

            FrameworkElementFactory host = new FrameworkElementFactory(typeof(Grid));
            host.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            host.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);

            FrameworkElementFactory cb = new FrameworkElementFactory(typeof(CheckBox));
            cb.SetValue(Control.TemplateProperty, cbTemplate);
            cb.SetValue(UIElement.FocusableProperty, false);
            cb.SetValue(FrameworkElement.CursorProperty, Cursors.Hand);
            cb.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            cb.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            cb.SetValue(FrameworkElement.ToolTipProperty, "Select row for centralized firewall actions above the table");

            Binding bind = new Binding("IsRowChecked")
            {
                Mode = BindingMode.TwoWay,
                UpdateSourceTrigger = UpdateSourceTrigger.PropertyChanged
            };
            cb.SetBinding(System.Windows.Controls.Primitives.ToggleButton.IsCheckedProperty, bind);

            cb.AddHandler(System.Windows.Controls.Primitives.ButtonBase.ClickEvent, new RoutedEventHandler(delegate(object sender, RoutedEventArgs e)
            {
                e.Handled = true;
                CheckBox box = sender as CheckBox;
                if (box != null && box.DataContext != null && onRowCheckedChanged != null)
                {
                    onRowCheckedChanged(box.DataContext, box.IsChecked == true);
                }
            }));

            host.AppendChild(cb);
            DataTemplate cellTemplate = new DataTemplate { VisualTree = host };

            DataGridTemplateColumn col = new DataGridTemplateColumn
            {
                Header = "✓",
                CellTemplate = cellTemplate,
                CanUserSort = false,
                CanUserReorder = false,
                CanUserResize = false,
                Width = new DataGridLength(34.0),
                MinWidth = 32.0,
                MaxWidth = 42.0
            };
            col.SetValue(TableColumnSoftInitialMaxProperty, 36.0);
            return col;
        }

        private static ControlTemplate BuildCompactGridRowCheckBoxTemplate()
        {
            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "BoxBd";
            bd.SetValue(FrameworkElement.WidthProperty, 15.0);
            bd.SetValue(FrameworkElement.HeightProperty, 15.0);
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(3.0));
            bd.SetValue(Border.BorderThicknessProperty, new Thickness(1.2));
            bd.SetValue(Border.BackgroundProperty, BrushInputBg);
            bd.SetValue(Border.BorderBrushProperty, BrushBorderBright);

            FrameworkElementFactory mark = new FrameworkElementFactory(typeof(TextBlock));
            mark.Name = "CheckGlyph";
            mark.SetValue(TextBlock.TextProperty, "✓");
            mark.SetValue(TextBlock.FontFamilyProperty, FontUi);
            mark.SetValue(TextBlock.FontSizeProperty, 10.5);
            mark.SetValue(TextBlock.FontWeightProperty, FontWeights.Bold);
            mark.SetValue(TextBlock.ForegroundProperty, BrushCyan);
            mark.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            mark.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            mark.SetValue(FrameworkElement.MarginProperty, new Thickness(0, -1, 0, 0));
            mark.SetValue(UIElement.VisibilityProperty, Visibility.Collapsed);
            bd.AppendChild(mark);

            ControlTemplate ct = new ControlTemplate(typeof(CheckBox));
            ct.VisualTree = bd;

            Trigger checkedTrig = new Trigger
            {
                Property = System.Windows.Controls.Primitives.ToggleButton.IsCheckedProperty,
                Value = true
            };
            checkedTrig.Setters.Add(new Setter(Border.BackgroundProperty, BrushCyanDim, "BoxBd"));
            checkedTrig.Setters.Add(new Setter(Border.BorderBrushProperty, BrushCyan, "BoxBd"));
            checkedTrig.Setters.Add(new Setter(UIElement.VisibilityProperty, Visibility.Visible, "CheckGlyph"));
            ct.Triggers.Add(checkedTrig);

            Trigger hoverTrig = new Trigger
            {
                Property = UIElement.IsMouseOverProperty,
                Value = true
            };
            hoverTrig.Setters.Add(new Setter(Border.BorderBrushProperty, BrushCyan, "BoxBd"));
            ct.Triggers.Add(hoverTrig);

            ct.Seal();
            return ct;
        }

        /// <summary>
        /// Builds a locked, horizontally centered firewall &amp; row-selection toolbar placed in a fixed Grid row
        /// directly above a DataGrid (outside the DataGrid's horizontal ScrollViewer) so scrolling wide columns
        /// left or right never moves the centered action buttons off-center.
        /// </summary>
        public static Border BuildLockedCenteredTableActionStrip(
            Action onCheckAll,
            Action onRemoveAll,
            out TextBlock checkedCountBadge,
            params Button[] firewallActionButtons)
        {
            Border strip = new Border
            {
                Background = BrushHeaderBg,
                BorderBrush = BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(10, 4, 10, 4),
                Margin = new Thickness(0, 0, 0, 5),
                HorizontalAlignment = HorizontalAlignment.Stretch
            };

            StackPanel centeredRow = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };

            Button btnCheckAll = MakeTacticalButton(
                "✓ Check All",
                BrushCyan,
                BrushCyanDim,
                BrushCyan,
                new Thickness(9, 2.5, 9, 2.5));
            btnCheckAll.Height = 27;
            btnCheckAll.Margin = new Thickness(0, 0, 6, 0);
            btnCheckAll.ToolTip = "Select all rows currently shown in this table";
            btnCheckAll.Click += delegate { if (onCheckAll != null) onCheckAll(); };
            centeredRow.Children.Add(btnCheckAll);

            Button btnRemoveAll = MakeTacticalButton(
                "✕ Remove All",
                BrushTextSecondary,
                BrushCardAltBg,
                BrushBorder,
                new Thickness(9, 2.5, 9, 2.5));
            btnRemoveAll.Height = 27;
            btnRemoveAll.Margin = new Thickness(0, 0, 8, 0);
            btnRemoveAll.ToolTip = "Deselect all checked rows in this table";
            btnRemoveAll.Click += delegate { if (onRemoveAll != null) onRemoveAll(); };
            centeredRow.Children.Add(btnRemoveAll);

            checkedCountBadge = MakeSingleLineText(
                "0 checked",
                10.0,
                FontWeights.SemiBold,
                BrushTextMuted,
                FontMono);
            Border countPill = new Border
            {
                Background = BrushCardAltBg,
                BorderBrush = BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(7, 2, 7, 2),
                VerticalAlignment = VerticalAlignment.Center,
                Child = checkedCountBadge
            };
            centeredRow.Children.Add(countPill);

            if (firewallActionButtons != null && firewallActionButtons.Length > 0)
            {
                Border sep = new Border
                {
                    Width = 1,
                    Height = 16,
                    Background = BrushBorderBright,
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(10, 0, 10, 0)
                };
                centeredRow.Children.Add(sep);

                for (int i = 0; i < firewallActionButtons.Length; i++)
                {
                    Button actBtn = firewallActionButtons[i];
                    if (actBtn == null) continue;
                    actBtn.Height = 27;
                    actBtn.Margin = new Thickness(0, 0, i < firewallActionButtons.Length - 1 ? 6 : 0, 0);
                    centeredRow.Children.Add(actBtn);
                }
            }

            strip.Child = centeredRow;
            return strip;
        }

        /// <summary>
        /// Wires a press-and-release single-click handler that ONLY fires when MouseLeftButtonDown (ClickCount == 1)
        /// originated on the same element and MouseLeftButtonUp completed within 7 px without a double-click or drag.
        /// Prevents orphan MouseLeftButtonUp leaks when exiting full-page overlays, dragging panels, or closing popups.
        /// </summary>
        public static void WireSafeSingleClick(
            UIElement element,
            Action onClick,
            bool markDownHandled,
            bool markUpHandled)
        {
            if (element == null) return;
            bool armed = false;
            Point downPt = new Point(0.0, 0.0);

            element.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
            {
                if (e.Handled || e.ClickCount >= 2)
                {
                    armed = false;
                    return;
                }
                armed = true;
                downPt = e.GetPosition(element);
                if (markDownHandled)
                {
                    e.Handled = true;
                }
            };

            element.MouseLeave += delegate
            {
                armed = false;
            };

            element.MouseLeftButtonUp += delegate(object s, MouseButtonEventArgs e)
            {
                bool wasArmed = armed;
                armed = false;
                if (!wasArmed || e.Handled)
                {
                    return;
                }
                Point upPt = e.GetPosition(element);
                if (Math.Abs(upPt.X - downPt.X) > 7.0 || Math.Abs(upPt.Y - downPt.Y) > 7.0)
                {
                    return;
                }
                if (markUpHandled)
                {
                    e.Handled = true;
                }
                if (onClick != null)
                {
                    onClick();
                }
            };
        }
    }

    public sealed class CertStatusForegroundConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            string s = (value as string) ?? "";
            if (string.Equals(s, "OK", StringComparison.OrdinalIgnoreCase))
                return WidgetTheme.BrushEmerald;
            if (string.Equals(s, "BAD", StringComparison.OrdinalIgnoreCase))
                return WidgetTheme.BrushCrimson;
            return WidgetTheme.BrushAmber;
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            return Binding.DoNothing;
        }
    }

    public sealed class CertStatusBackgroundConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            string s = (value as string) ?? "";
            if (string.Equals(s, "OK", StringComparison.OrdinalIgnoreCase))
                return WidgetTheme.BrushEmeraldDim;
            if (string.Equals(s, "BAD", StringComparison.OrdinalIgnoreCase))
                return WidgetTheme.BrushCrimsonDim;
            return WidgetTheme.BrushAmberDim;
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            return Binding.DoNothing;
        }
    }
}
