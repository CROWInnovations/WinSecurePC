using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Threading;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    public sealed class SurfaceResolvedBrushes
    {
        public string SurfaceKey;
        public Color PureColor;
        public Color ShadedRgbColor;
        public SolidColorBrush AccentForeground;
        public SolidColorBrush ActiveUnderlineBrush;
        public SolidColorBrush ActiveTabOutlineBrush;
        public SolidColorBrush ActiveTabFillBrush;
        public SolidColorBrush InactiveSubTabFillBrush;
        public SolidColorBrush InactiveSubTabForeground;
        public SolidColorBrush InactiveSubTabBorder;
        public SolidColorBrush InactiveBottomShelfBrush;
        public SolidColorBrush ShadedSurfaceBackground;
        public SolidColorBrush ShadedCanvasBackground;
        public SolidColorBrush ShadedSurfaceBorder;
        public SolidColorBrush ShadedInnerCardBackground;
        public SolidColorBrush ShadedInnerCardBorder;
        public SolidColorBrush ShadedDataGridRowBg;
        public SolidColorBrush ShadedDataGridAltRowBg;
        public LinearGradientBrush TabBannerBackgroundBrush;
        public SolidColorBrush TabBannerBorderBrush;
        public SolidColorBrush MenuSectionBackground;
        public SolidColorBrush MenuSectionHeaderBackground;
        public SolidColorBrush MenuSectionBorder;
        public SolidColorBrush MenuSectionTitleForeground;
        public SolidColorBrush MenuSectionAccentBar;
    }

    /// <summary>
    /// Resolves webpage / notebook folder tab styles, lighter sky-blue tab button banners, +25% brighter
    /// shaded colored backgrounds, vivid matching outlines, inner card tints, DataGrid row tints, and
    /// right-click menu section palettes for every Page, Sub-Page, Sub-Sub-Page, and Context Menu section.
    /// </summary>
    public static class SurfaceThemePalette
    {
        public static readonly DependencyProperty AssignedSurfaceKeyProperty =
            DependencyProperty.RegisterAttached("AssignedSurfaceKey", typeof(string), typeof(SurfaceThemePalette), new PropertyMetadata(null));

        public static readonly DependencyProperty IsShadedCanvasTargetProperty =
            DependencyProperty.RegisterAttached("IsShadedCanvasTarget", typeof(bool), typeof(SurfaceThemePalette), new PropertyMetadata(false));

        public static readonly DependencyProperty IsTabBannerStripProperty =
            DependencyProperty.RegisterAttached("IsTabBannerStrip", typeof(bool), typeof(SurfaceThemePalette), new PropertyMetadata(false));

        public static readonly DependencyProperty ExcludeFromSurfaceTintProperty =
            DependencyProperty.RegisterAttached("ExcludeFromSurfaceTint", typeof(bool), typeof(SurfaceThemePalette), new PropertyMetadata(false));

        public static readonly DependencyProperty IsAutoTintedCardProperty =
            DependencyProperty.RegisterAttached("IsAutoTintedCard", typeof(bool), typeof(SurfaceThemePalette), new PropertyMetadata(false));

        public static readonly DependencyProperty TabBottomIndicatorBrushProperty =
            DependencyProperty.RegisterAttached("TabBottomIndicatorBrush", typeof(Brush), typeof(SurfaceThemePalette), new PropertyMetadata(Brushes.Transparent));

        public static readonly DependencyProperty LeftTabUnderlineBrushProperty =
            DependencyProperty.RegisterAttached("LeftTabUnderlineBrush", typeof(Brush), typeof(SurfaceThemePalette), new PropertyMetadata(Brushes.Transparent));

        public static readonly DependencyProperty LeftTabBarWidthProperty =
            DependencyProperty.RegisterAttached("LeftTabBarWidth", typeof(double), typeof(SurfaceThemePalette), new PropertyMetadata(4.0));

        public static readonly DependencyProperty RightTabBarWidthProperty =
            DependencyProperty.RegisterAttached("RightTabBarWidth", typeof(double), typeof(SurfaceThemePalette), new PropertyMetadata(0.0));

        public static readonly DependencyProperty IsHorizontalDistributedProperty =
            DependencyProperty.RegisterAttached("IsHorizontalDistributed", typeof(bool), typeof(SurfaceThemePalette), new PropertyMetadata(false));

        public static readonly DependencyProperty DistributedHorizontalVisualProperty =
            DependencyProperty.RegisterAttached("DistributedHorizontalVisual", typeof(object), typeof(SurfaceThemePalette), new PropertyMetadata(null));

        public static readonly DependencyProperty LeftTabCornerRadiusProperty =
            DependencyProperty.RegisterAttached("LeftTabCornerRadius", typeof(CornerRadius), typeof(SurfaceThemePalette), new PropertyMetadata(new CornerRadius(5)));

        public static void SetLeftTabUnderlineBrush(DependencyObject obj, Brush brush)
        {
            if (obj != null) obj.SetValue(LeftTabUnderlineBrushProperty, brush ?? Brushes.Transparent);
        }

        public static void SetLeftTabBarWidth(DependencyObject obj, double width)
        {
            if (obj != null) obj.SetValue(LeftTabBarWidthProperty, width);
        }

        public static void SetRightTabBarWidth(DependencyObject obj, double width)
        {
            if (obj != null) obj.SetValue(RightTabBarWidthProperty, width);
        }

        public static void SetIsHorizontalDistributed(DependencyObject obj, bool distributed)
        {
            if (obj != null) obj.SetValue(IsHorizontalDistributedProperty, distributed);
        }

        public static bool GetIsHorizontalDistributed(DependencyObject obj)
        {
            return obj != null && (bool)obj.GetValue(IsHorizontalDistributedProperty);
        }

        public static void SetDistributedHorizontalVisual(DependencyObject obj, object visual)
        {
            if (obj != null) obj.SetValue(DistributedHorizontalVisualProperty, visual);
        }

        public static void SetLeftTabCornerRadius(DependencyObject obj, CornerRadius radius)
        {
            if (obj != null) obj.SetValue(LeftTabCornerRadiusProperty, radius);
        }

        public static void SetAssignedSurfaceKey(DependencyObject obj, string surfaceKey)
        {
            if (obj != null) obj.SetValue(AssignedSurfaceKeyProperty, surfaceKey);
        }

        public static string GetAssignedSurfaceKey(DependencyObject obj)
        {
            return obj != null ? (obj.GetValue(AssignedSurfaceKeyProperty) as string) : null;
        }

        public static void SetIsShadedCanvasTarget(DependencyObject obj, bool isTarget)
        {
            if (obj != null) obj.SetValue(IsShadedCanvasTargetProperty, isTarget);
        }

        public static bool GetIsShadedCanvasTarget(DependencyObject obj)
        {
            return obj != null && (bool)obj.GetValue(IsShadedCanvasTargetProperty);
        }

        public static void SetIsTabBannerStrip(DependencyObject obj, bool isBanner)
        {
            if (obj != null) obj.SetValue(IsTabBannerStripProperty, isBanner);
        }

        public static bool GetIsTabBannerStrip(DependencyObject obj)
        {
            return obj != null && (bool)obj.GetValue(IsTabBannerStripProperty);
        }

        public static void SetExcludeFromSurfaceTint(DependencyObject obj, bool exclude)
        {
            if (obj != null) obj.SetValue(ExcludeFromSurfaceTintProperty, exclude);
        }

        public static bool GetExcludeFromSurfaceTint(DependencyObject obj)
        {
            return obj != null && (bool)obj.GetValue(ExcludeFromSurfaceTintProperty);
        }

        private static void SetIsAutoTintedCard(DependencyObject obj, bool val)
        {
            if (obj != null) obj.SetValue(IsAutoTintedCardProperty, val);
        }

        private static bool GetIsAutoTintedCard(DependencyObject obj)
        {
            return obj != null && (bool)obj.GetValue(IsAutoTintedCardProperty);
        }

        public static void SetTabBottomIndicatorBrush(DependencyObject obj, Brush brush)
        {
            if (obj != null) obj.SetValue(TabBottomIndicatorBrushProperty, brush ?? Brushes.Transparent);
        }

        public static Brush GetTabBottomIndicatorBrush(DependencyObject obj)
        {
            return obj != null ? (obj.GetValue(TabBottomIndicatorBrushProperty) as Brush) : Brushes.Transparent;
        }

        public static SurfaceResolvedBrushes Resolve(string surfaceKey)
        {
            return ResolveForSettings(surfaceKey, UserDisplaySettings.Current);
        }

        public static SurfaceResolvedBrushes ResolveForSettings(string surfaceKey, UserDisplaySettings settings)
        {
            UserDisplaySettings s = settings ?? UserDisplaySettings.Current;
            SurfaceColorConfig cfg = s.GetSurfaceColor(surfaceKey);
            return BuildBrushes(
                cfg.SurfaceKey,
                cfg.HexColor,
                cfg.ShadePct,
                cfg.OpacityPct,
                cfg.BrightnessPct,
                s.IsLightMode,
                s.DashboardBrightnessPct);
        }

        public static SurfaceResolvedBrushes BuildBrushes(
            string surfaceKey,
            string hexColor,
            double shadePct,
            double opacityPct,
            bool isLightMode,
            double dashboardBrightnessPct)
        {
            return BuildBrushes(
                surfaceKey,
                hexColor,
                shadePct,
                opacityPct,
                SurfaceColorCatalog.DefaultSurfaceBrightnessPct,
                isLightMode,
                dashboardBrightnessPct);
        }

        public static SurfaceResolvedBrushes BuildBrushes(
            string surfaceKey,
            string hexColor,
            double shadePct,
            double opacityPct,
            double brightnessPct,
            bool isLightMode,
            double dashboardBrightnessPct)
        {
            byte r, g, b;
            if (!SurfaceColorCatalog.TryParseHexRgb(hexColor, out r, out g, out b))
            {
                r = 56; g = 189; b = 248;
            }

            double shadeUnit = WidgetTheme.ClampSafe(shadePct / 100.0, 0.18, 1.0);
            double opacUnit = WidgetTheme.ClampSafe(opacityPct / 100.0, 0.04, 0.60);
            double brightFactor = WidgetTheme.ClampSafe(
                (brightnessPct <= 0.0 ? SurfaceColorCatalog.DefaultSurfaceBrightnessPct : brightnessPct) / 100.0,
                0.50,
                1.80);
            double dashFactor = isLightMode ? 1.0 : WidgetTheme.ClampSafe(dashboardBrightnessPct / 100.0, 0.55, 1.35);

            Color pure = Color.FromRgb(r, g, b);

            // Lift HSV value smoothly with brightFactor so 125% default is +25% brighter and vivid
            double hDeg, sUnit, vUnit;
            SurfaceColorCatalog.RgbToHsv(r, g, b, out hDeg, out sUnit, out vUnit);
            double shadedV = WidgetTheme.ClampSafe(vUnit * shadeUnit * (0.76 + (0.24 * brightFactor)), 0.16, 1.0);
            double shadedS = WidgetTheme.ClampSafe(sUnit * (brightFactor > 1.25 ? (1.0 - ((brightFactor - 1.25) * 0.18)) : 1.0), 0.0, 1.0);
            byte sr, sg, sb;
            SurfaceColorCatalog.HsvToRgb(hDeg, shadedS, shadedV, out sr, out sg, out sb);
            Color shadedRgb = Color.FromRgb(sr, sg, sb);

            Color baseCard = isLightMode ? Color.FromRgb(248, 250, 253) : Color.FromRgb(12, 19, 35);
            Color baseInnerCard = isLightMode ? Color.FromRgb(252, 253, 255) : Color.FromRgb(10, 16, 30);
            Color baseRowAlt = isLightMode ? Color.FromRgb(239, 245, 251) : Color.FromRgb(15, 24, 44);
            Color baseCanvas = isLightMode ? Color.FromRgb(241, 246, 251) : Color.FromRgb(7, 12, 23);
            Color baseMenu = isLightMode ? Color.FromRgb(236, 242, 249) : Color.FromRgb(14, 22, 40);
            Color baseBorder = isLightMode ? Color.FromRgb(176, 192, 212) : Color.FromRgb(34, 50, 76);

            Color blendTint = isLightMode
                ? BlendRgb(pure, Color.FromRgb(255, 255, 255), WidgetTheme.ClampSafe((1.0 - shadeUnit) * 0.28, 0.0, 0.32))
                : ScaleColor(shadedRgb, WidgetTheme.ClampSafe(dashFactor * (0.88 + (0.18 * brightFactor)), 0.55, 1.55));

            // Effective opacity incorporates per-page BrightnessPct (+25% brighter at default 125%)
            double effOpac = isLightMode
                ? WidgetTheme.ClampSafe(opacUnit * brightFactor * 0.78, 0.04, 0.52)
                : WidgetTheme.ClampSafe(opacUnit * brightFactor * 1.04, 0.05, 0.58);

            Color pageBg = BlendRgb(baseCard, blendTint, effOpac);
            Color innerCardBg = BlendRgb(baseInnerCard, blendTint, WidgetTheme.ClampSafe(effOpac * 0.78, 0.04, 0.48));
            Color canvasBg = BlendRgb(baseCanvas, blendTint, WidgetTheme.ClampSafe(effOpac * 0.90, 0.04, 0.50));
            Color rowBg = BlendRgb(baseCard, blendTint, WidgetTheme.ClampSafe(effOpac * 0.86, 0.04, 0.48));
            Color rowAltBg = BlendRgb(baseRowAlt, blendTint, WidgetTheme.ClampSafe(effOpac * 1.16, 0.05, 0.54));

            // Vivid, unmistakable matching color OUTLINE for every page, sub-page, and sub-sub-page
            double borderTintStrength = WidgetTheme.ClampSafe((isLightMode ? 0.58 : 0.68) * (0.78 + (0.22 * brightFactor)), 0.38, 0.92);
            Color surfBorder = BlendRgb(baseBorder, isLightMode ? pure : ScaleColor(pure, 1.08), borderTintStrength);
            Color innerCardBorder = BlendRgb(baseBorder, pure, WidgetTheme.ClampSafe(borderTintStrength * 0.68, 0.28, 0.76));

            // Readable accent foreground for active tab labels, outlines & menu section titles (always >= 5.2:1 WCAG contrast)
            Color accentFg = EnsureReadableAccent(pure, shadeUnit, brightFactor, isLightMode);

            // SOLID OPAQUE Webpage / Notebook Folder Tab fills so tabs stand out crisply against Lighter Sky-Blue Tab Banners!
            Color tabDarkBase = Color.FromRgb(13, 21, 38);
            Color tabLightBase = Color.FromRgb(248, 251, 255);

            double activeTabMix = WidgetTheme.ClampSafe((isLightMode ? 0.30 : 0.46) * (0.82 + (0.18 * brightFactor)), 0.22, 0.66);
            Color activeTabFill = isLightMode
                ? BlendRgb(Color.FromRgb(255, 255, 255), pure, activeTabMix)
                : BlendRgb(tabDarkBase, blendTint, activeTabMix);

            Color activeTabOutline = isLightMode
                ? BlendRgb(pure, Color.FromRgb(15, 23, 42), 0.14)
                : BlendRgb(accentFg, Color.FromRgb(255, 255, 255), 0.14);

            double inactiveTabMix = WidgetTheme.ClampSafe((isLightMode ? 0.17 : 0.27) * (0.84 + (0.16 * brightFactor)), 0.12, 0.44);
            Color inactiveSubFill = isLightMode
                ? BlendRgb(tabLightBase, pure, inactiveTabMix)
                : BlendRgb(Color.FromRgb(10, 17, 31), blendTint, inactiveTabMix);

            Color inactiveSubFg = isLightMode
                ? BlendRgb(Color.FromRgb(30, 41, 59), accentFg, 0.68)
                : BlendRgb(Color.FromRgb(198, 212, 228), accentFg, 0.76);

            Color inactiveSubBorder = isLightMode
                ? BlendRgb(Color.FromRgb(148, 168, 192), pure, 0.66)
                : BlendRgb(Color.FromRgb(42, 62, 92), accentFg, 0.64);

            Color inactiveShelfLine = isLightMode
                ? BlendRgb(Color.FromRgb(148, 176, 206), pure, 0.35)
                : BlendRgb(Color.FromRgb(32, 54, 82), pure, 0.32);

            // Lighter Sky-Blue (or user-customized) Tab Button Banner Strip behind the folder tabs
            Color bannerBaseTop = isLightMode ? Color.FromRgb(218, 239, 253) : Color.FromRgb(24, 58, 92);
            Color bannerBaseBot = isLightMode ? Color.FromRgb(196, 228, 250) : Color.FromRgb(17, 43, 70);
            double bannerMix = WidgetTheme.ClampSafe(opacUnit * brightFactor * (isLightMode ? 0.95 : 1.15), 0.14, 0.78);
            Color bannerTopCol = BlendRgb(bannerBaseTop, isLightMode ? pure : ScaleColor(shadedRgb, 1.12), bannerMix);
            Color bannerBotCol = BlendRgb(bannerBaseBot, isLightMode ? pure : shadedRgb, WidgetTheme.ClampSafe(bannerMix * 0.84, 0.10, 0.72));
            LinearGradientBrush bannerGrad = new LinearGradientBrush(bannerTopCol, bannerBotCol, 90.0);
            bannerGrad.Freeze();
            Color bannerBorderCol = BlendRgb(baseBorder, pure, isLightMode ? 0.64 : 0.72);

            // Right-Click Menu section gentle shaded background + crisp elevated header band + easy-to-see section title
            double menuOpac = WidgetTheme.ClampSafe(effOpac * 1.12, 0.10, 0.54);
            Color menuSecBg = BlendRgb(baseMenu, blendTint, menuOpac);
            Color menuHdrBg = BlendRgb(baseMenu, blendTint, WidgetTheme.ClampSafe(menuOpac * 1.34, 0.14, 0.60));
            Color menuSecBorder = BlendRgb(baseBorder, pure, isLightMode ? 0.54 : 0.62);
            Color menuTitleFg = isLightMode
                ? BlendRgb(Color.FromRgb(15, 23, 42), accentFg, 0.80)
                : BlendRgb(Color.FromRgb(230, 238, 248), accentFg, 0.76);

            return new SurfaceResolvedBrushes
            {
                SurfaceKey = surfaceKey ?? "",
                PureColor = pure,
                ShadedRgbColor = shadedRgb,
                AccentForeground = Freeze(accentFg),
                ActiveUnderlineBrush = Freeze(accentFg),
                ActiveTabOutlineBrush = Freeze(activeTabOutline),
                ActiveTabFillBrush = Freeze(activeTabFill),
                InactiveSubTabFillBrush = Freeze(inactiveSubFill),
                InactiveSubTabForeground = Freeze(inactiveSubFg),
                InactiveSubTabBorder = Freeze(inactiveSubBorder),
                InactiveBottomShelfBrush = Freeze(inactiveShelfLine),
                ShadedSurfaceBackground = Freeze(pageBg),
                ShadedCanvasBackground = Freeze(canvasBg),
                ShadedSurfaceBorder = Freeze(surfBorder),
                ShadedInnerCardBackground = Freeze(innerCardBg),
                ShadedInnerCardBorder = Freeze(innerCardBorder),
                ShadedDataGridRowBg = Freeze(rowBg),
                ShadedDataGridAltRowBg = Freeze(rowAltBg),
                TabBannerBackgroundBrush = bannerGrad,
                TabBannerBorderBrush = Freeze(bannerBorderCol),
                MenuSectionBackground = Freeze(menuSecBg),
                MenuSectionHeaderBackground = Freeze(menuHdrBg),
                MenuSectionBorder = Freeze(menuSecBorder),
                MenuSectionTitleForeground = Freeze(menuTitleFg),
                MenuSectionAccentBar = Freeze(accentFg)
            };
        }

        /// <summary>
        /// Styles a navigation button as an unmistakable webpage / notebook folder tab with a rounded-top
        /// 3-sided colored outline, opaque shaded tab face, and fixed 3px bottom indicator slot.
        /// </summary>
        public static readonly SolidColorBrush CleanDarkWorkspaceBrush = Freeze(Color.FromRgb(10, 16, 28));
        public static readonly SolidColorBrush CleanDarkTopShelfLineBrush = Freeze(Color.FromRgb(30, 46, 72));

        public static void StyleNavigationTabButton(Button btn, string surfaceKey, bool active, bool tintWhenInactive)
        {
            if (btn == null) return;
            SurfaceResolvedBrushes pal = Resolve(surfaceKey);
            btn.Tag = active ? "active" : "inactive";

            SolidColorBrush brightText = Freeze(BlendRgb(pal.AccentForeground.Color, Color.FromRgb(255, 255, 255), active ? 0.24 : 0.08));

            if (active)
            {
                // Selected Sub / Sub-Sub Tab: zero colored wash; dark surface opens at bottom & flows seamlessly into the active page!
                btn.Background = CleanDarkWorkspaceBrush;
                btn.BorderBrush = pal.AccentForeground;
                btn.BorderThickness = new Thickness(1.4, 1.8, 1.4, 0);
                btn.Foreground = brightText;
                btn.FontWeight = FontWeights.Bold;
                SetTabBottomIndicatorBrush(btn, CleanDarkWorkspaceBrush);
                btn.Margin = new Thickness(1.5, 4, 1.5, -1.6);
                Panel.SetZIndex(btn, 30);
            }
            else
            {
                // Unselected Sub / Sub-Sub Tab: completely transparent (no colored shading or box), vivid 3D colored font
                btn.Background = Brushes.Transparent;
                btn.BorderBrush = Brushes.Transparent;
                btn.BorderThickness = new Thickness(1.4, 1.8, 1.4, 0);
                btn.Foreground = brightText;
                btn.FontWeight = FontWeights.SemiBold;
                SetTabBottomIndicatorBrush(btn, Brushes.Transparent);
                btn.Margin = new Thickness(1.5, 4, 1.5, 1.0);
                Panel.SetZIndex(btn, 2);
            }
        }

        public static void StyleVerticalNavigationTabButton(Button btn, string surfaceKey, bool active, bool tintWhenInactive)
        {
            StyleVerticalNavigationTabButton(btn, surfaceKey, active, tintWhenInactive, null);
        }

        public static void StyleVerticalNavigationTabButton(
            Button btn,
            string surfaceKey,
            bool active,
            bool tintWhenInactive,
            LeftSidebarSectionStyleConfig secCfg)
        {
            if (btn == null) return;
            LeftSidebarSectionStyleConfig cfg = secCfg ?? LeftSidebarSectionStyleConfig.CreateDefault(0);
            SurfaceResolvedBrushes pal = Resolve(surfaceKey);
            btn.Tag = active ? "active" : "inactive";

            // 1. Font Size & Selected Standout Font Boost (True 1:1 physical px scale)
            double baseFs = WidgetTheme.ClampSafe(cfg.FontSize, 10.0, 22.0);
            double activeBoost = active ? WidgetTheme.ClampSafe(cfg.ActiveFontBoostPx, 0.0, 4.0) : 0.0;
            btn.FontSize = Math.Round(baseFs + activeBoost, 1);
            btn.FontWeight = active
                ? (cfg.BoldWhenSelected ? FontWeights.ExtraBold : FontWeights.SemiBold)
                : FontWeights.SemiBold;

            // 2. Font & Active Accent Bar Colors:
            //    Custom colors apply STRICTLY to the currently selected button; unselected buttons always retain standard theme foreground!
            Color themeCol = pal.AccentForeground.Color;
            Brush fgBrush;
            Brush barAccentBrush;
            if (active && cfg.UseCustomColors)
            {
                byte sr, sg, sb;
                SurfaceColorCatalog.TryParseHexRgb(cfg.CustomSelectedTextHex, out sr, out sg, out sb);
                byte ar, ag, ab;
                SurfaceColorCatalog.TryParseHexRgb(cfg.CustomAccentBarHex, out ar, out ag, out ab);
                fgBrush = Freeze(Color.FromRgb(sr, sg, sb));
                barAccentBrush = Freeze(Color.FromRgb(ar, ag, ab));
            }
            else
            {
                // Brightened active foreground (+38% white highlight) vs slightly softened inactive foreground (-28% toward dark slate) so active jumps out!
                fgBrush = active
                    ? Freeze(BlendRgb(themeCol, Color.FromRgb(255, 255, 255), 0.38))
                    : Freeze(BlendRgb(themeCol, Color.FromRgb(126, 146, 174), 0.28));
                barAccentBrush = Freeze(BlendRgb(themeCol, Color.FromRgb(255, 255, 255), 0.22));
            }
            btn.Foreground = fgBrush;
            double barWidth = WidgetTheme.ClampSafe(cfg.ActiveBarWidthPx, 2.0, 7.0);
            bool dockedRight = UserDisplaySettings.Current.IsSidebarDockedRight;
            SetLeftTabBarWidth(btn, dockedRight ? 0.0 : barWidth);
            SetRightTabBarWidth(btn, dockedRight ? barWidth : 0.0);
            SetTabBottomIndicatorBrush(btn, active ? barAccentBrush : Brushes.Transparent);
            SetLeftTabUnderlineBrush(btn, (active && cfg.ShowActiveBottomUnderline) ? barAccentBrush : Brushes.Transparent);

            // 3. Horizontal & Vertical Alignment, Distribution, Button Height, Side Padding (down to 1px) & Spacing
            string vAlign = (cfg.VerticalAlignmentMode ?? "middle").Trim().ToLowerInvariant();
            VerticalAlignment vertContentAlign = vAlign == "top"
                ? VerticalAlignment.Top
                : (vAlign == "bottom" ? VerticalAlignment.Bottom : VerticalAlignment.Center);
            btn.VerticalContentAlignment = vertContentAlign;

            string align = (cfg.TextAlignmentMode ?? "left").Trim().ToLowerInvariant();
            if (align == "distribute_h")
            {
                btn.HorizontalContentAlignment = HorizontalAlignment.Stretch;
                SetIsHorizontalDistributed(btn, true);
                SetDistributedHorizontalVisual(btn, BuildDistributedHorizontalLabelGrid(
                    btn.Content != null ? btn.Content.ToString() : "",
                    btn.FontSize,
                    btn.FontWeight,
                    fgBrush,
                    vertContentAlign));
            }
            else
            {
                SetIsHorizontalDistributed(btn, false);
                SetDistributedHorizontalVisual(btn, null);
                btn.HorizontalContentAlignment = align == "center"
                    ? HorizontalAlignment.Center
                    : (align == "right" ? HorizontalAlignment.Right : HorizontalAlignment.Left);
            }

            btn.MinHeight = WidgetTheme.ClampSafe(cfg.ButtonMinHeightPx, 26.0, 46.0);
            double padX = WidgetTheme.ClampSafe(cfg.ButtonPadX, 1.0, 20.0);
            btn.Padding = new Thickness(padX, 2.5, padX, 2.5);
            btn.Margin = new Thickness(0, 0, 0, WidgetTheme.ClampSafe(cfg.ButtonSpacingPx, 0.0, 18.0));

            // 4. Button Shading (Strictly OFF / Transparent by default right now unless user enables EnableButtonShading)
            bool applyBtnShade = cfg.EnableButtonShading && (!cfg.ButtonShadingSelectedOnly || active);
            if (applyBtnShade)
            {
                byte shr, shg, shb;
                SurfaceColorCatalog.TryParseHexRgb(cfg.ButtonShadingHex, out shr, out shg, out shb);
                double op = WidgetTheme.ClampSafe(cfg.ButtonShadingOpacityPct, 5.0, 90.0) / 100.0;
                if (!active && !cfg.ButtonShadingSelectedOnly) op *= 0.55;
                byte alpha = (byte)Math.Max(10, Math.Min(235, (int)Math.Round(op * 255.0)));
                btn.Background = Freeze(Color.FromArgb(alpha, shr, shg, shb));
            }
            else
            {
                btn.Background = Brushes.Transparent;
            }

            // 5. Button Box / Outline Border (Strictly OFF by default right now unless user enables EnableBox)
            double cRad = WidgetTheme.ClampSafe(cfg.BoxCornerRadiusPx, 0.0, 12.0);
            SetLeftTabCornerRadius(btn, new CornerRadius(cRad));
            bool applyBox = cfg.EnableBox && (!cfg.BoxSelectedOnly || active);
            if (applyBox)
            {
                byte bxr, bxg, bxb;
                SurfaceColorCatalog.TryParseHexRgb(cfg.BoxColorHex, out bxr, out bxg, out bxb);
                double th = WidgetTheme.ClampSafe(cfg.BoxThicknessPx, 1.0, 3.5);
                byte bAlpha = active ? (byte)235 : (byte)135;
                btn.BorderBrush = Freeze(Color.FromArgb(bAlpha, bxr, bxg, bxb));
                btn.BorderThickness = new Thickness(th);
            }
            else
            {
                btn.BorderBrush = Brushes.Transparent;
                btn.BorderThickness = new Thickness(0);
            }

            // 6. Glow Effect (Strictly OFF / null by default right now unless user enables EnableGlow)
            bool applyGlow = cfg.EnableGlow && (!cfg.GlowSelectedOnly || active);
            if (applyGlow)
            {
                byte glr, glg, glb;
                SurfaceColorCatalog.TryParseHexRgb(cfg.GlowColorHex, out glr, out glg, out glb);
                double glRad = WidgetTheme.ClampSafe(cfg.GlowRadiusPx, 2.0, 24.0);
                double glOp = WidgetTheme.ClampSafe(cfg.GlowOpacityPct, 15.0, 100.0) / 100.0;
                if (!active && !cfg.GlowSelectedOnly) glOp *= 0.55;
                System.Windows.Media.Effects.DropShadowEffect glowFx = new System.Windows.Media.Effects.DropShadowEffect
                {
                    Color = Color.FromRgb(glr, glg, glb),
                    ShadowDepth = 0.0,
                    BlurRadius = glRad,
                    Opacity = glOp
                };
                glowFx.Freeze();
                btn.Effect = glowFx;
            }
            else
            {
                btn.Effect = null;
            }

            Panel.SetZIndex(btn, active ? 12 : 2);
        }

        private static UIElement BuildDistributedHorizontalLabelGrid(
            string rawLabel,
            double fontSize,
            FontWeight fontWeight,
            Brush fgBrush,
            VerticalAlignment verticalAlign)
        {
            string clean = (rawLabel ?? "").Trim();
            if (string.IsNullOrEmpty(clean))
            {
                return new Grid();
            }

            // Split multi-word labels by words, or single-word labels by characters so every label distributes edge-to-edge cleanly
            string[] tokens;
            if (clean.IndexOf(' ') >= 0)
            {
                tokens = clean.Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            }
            else
            {
                tokens = new string[clean.Length];
                for (int c = 0; c < clean.Length; c++)
                {
                    tokens[c] = clean[c].ToString();
                }
            }

            if (tokens.Length <= 1)
            {
                TextBlock single = WidgetTheme.MakeSingleLineText(clean, fontSize, fontWeight, fgBrush, WidgetTheme.FontUi);
                single.HorizontalAlignment = HorizontalAlignment.Center;
                single.VerticalAlignment = verticalAlign;
                return single;
            }

            Grid g = new Grid
            {
                HorizontalAlignment = HorizontalAlignment.Stretch,
                VerticalAlignment = verticalAlign,
                IsHitTestVisible = false
            };

            for (int i = 0; i < tokens.Length; i++)
            {
                if (i > 0)
                {
                    g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 1.0 });
                }
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                TextBlock tb = new TextBlock
                {
                    Text = tokens[i],
                    FontFamily = WidgetTheme.FontUi,
                    FontSize = fontSize,
                    FontWeight = fontWeight,
                    Foreground = fgBrush,
                    TextWrapping = TextWrapping.NoWrap,
                    VerticalAlignment = verticalAlign
                };
                Grid.SetColumn(tb, i * 2);
                g.Children.Add(tb);
            }
            return g;
        }

        public static void StyleLeftSidebarSectionContainer(Border sectionBorder, LeftSidebarSectionStyleConfig secCfg)
        {
            if (sectionBorder == null) return;
            LeftSidebarSectionStyleConfig cfg = secCfg ?? LeftSidebarSectionStyleConfig.CreateDefault(0);
            if (cfg.EnableSectionShading)
            {
                byte sr, sg, sb;
                SurfaceColorCatalog.TryParseHexRgb(cfg.SectionShadingHex, out sr, out sg, out sb);
                double op = WidgetTheme.ClampSafe(cfg.SectionShadingOpacityPct, 5.0, 85.0) / 100.0;
                byte alpha = (byte)Math.Max(10, Math.Min(220, (int)Math.Round(op * 255.0)));
                sectionBorder.Background = Freeze(Color.FromArgb(alpha, sr, sg, sb));
                sectionBorder.BorderBrush = Freeze(Color.FromArgb((byte)Math.Min(220, alpha + 35), sr, sg, sb));
                sectionBorder.BorderThickness = new Thickness(1);
                sectionBorder.CornerRadius = new CornerRadius(6);
                sectionBorder.Padding = new Thickness(5, 5, 5, 3);
            }
            else
            {
                sectionBorder.Background = Brushes.Transparent;
                sectionBorder.BorderBrush = Brushes.Transparent;
                sectionBorder.BorderThickness = new Thickness(0);
                sectionBorder.CornerRadius = new CornerRadius(0);
                sectionBorder.Padding = new Thickness(0);
            }
        }

        /// <summary>
        /// Clean dark unboxed banner strip at default; live-tinted when the user customizes
        /// banner.main_tabs / banner.sub_tabs / banner.subsub_tabs in Settings -> Page & Menu Colors.
        /// </summary>
        public static void ApplyTabBannerStrip(Border bannerBorder, string bannerSurfaceKey)
        {
            if (bannerBorder == null) return;
            string key = string.IsNullOrEmpty(bannerSurfaceKey) ? "banner.sub_tabs" : bannerSurfaceKey;
            SetIsTabBannerStrip(bannerBorder, true);
            SetAssignedSurfaceKey(bannerBorder, key);
            SurfaceColorConfig cfg = UserDisplaySettings.Current.GetSurfaceColor(key);
            if (!SurfaceColorCatalog.IsAtDefault(cfg))
            {
                SurfaceResolvedBrushes pal = Resolve(key);
                bannerBorder.Background = pal.TabBannerBackgroundBrush;
                bannerBorder.BorderBrush = pal.TabBannerBorderBrush;
            }
            else
            {
                bannerBorder.Background = Brushes.Transparent;
                bannerBorder.BorderBrush = Brushes.Transparent;
            }
        }

        /// <summary>
        /// Styles a Sub-Sub button inside the persistent Drop-Down Sub-Sub panel below the Sub-Panel row:
        /// completely unshaded background, 3D colored font, and a crisp 2.5px bottom accent underline when active.
        /// </summary>
        public static void StyleDropdownSubSubButton(Button btn, string surfaceKey, bool active)
        {
            if (btn == null) return;
            SurfaceResolvedBrushes pal = Resolve(surfaceKey);
            btn.Tag = active ? "active" : "inactive";
            SolidColorBrush brightText = Freeze(BlendRgb(pal.AccentForeground.Color, Color.FromRgb(255, 255, 255), active ? 0.28 : 0.10));

            btn.Background = Brushes.Transparent;
            btn.BorderBrush = Brushes.Transparent;
            btn.BorderThickness = new Thickness(0);
            btn.Foreground = brightText;
            btn.FontWeight = active ? FontWeights.Bold : FontWeights.SemiBold;
            SetTabBottomIndicatorBrush(btn, active ? pal.AccentForeground : Brushes.Transparent);
            btn.Margin = new Thickness(3, 1, 3, 1);
            Panel.SetZIndex(btn, active ? 15 : 2);
        }

        /// <summary>
        /// Applies the gentle shaded background tint of the pressed button's surfaceKey to the page/sub-page/sub-sub-page
        /// container and its inner tables/cards while keeping zero outer colored box border.
        /// </summary>
        public static void ApplyShadedSurfaceToContainer(Border surfaceBorder, DependencyObject subtreeRoot, string surfaceKey)
        {
            if (string.IsNullOrEmpty(surfaceKey)) return;
            SurfaceResolvedBrushes pal = Resolve(surfaceKey);
            if (surfaceBorder != null)
            {
                SetAssignedSurfaceKey(surfaceBorder, surfaceKey);
                surfaceBorder.Background = pal.ShadedSurfaceBackground;
                surfaceBorder.BorderBrush = Brushes.Transparent;
                surfaceBorder.BorderThickness = new Thickness(0);
            }
            if (subtreeRoot != null)
            {
                TintChildGridsRecursive(subtreeRoot, surfaceBorder ?? subtreeRoot, pal, new HashSet<DependencyObject>());
            }
        }

        private static void TintChildGridsRecursive(
            DependencyObject node,
            DependencyObject topRoot,
            SurfaceResolvedBrushes pal,
            HashSet<DependencyObject> visited)
        {
            if (node == null || !visited.Add(node)) return;
            if (GetExcludeFromSurfaceTint(node)) return;

            if (!ReferenceEquals(node, topRoot))
            {
                if (GetIsTabBannerStrip(node))
                {
                    return;
                }
                string childKey = GetAssignedSurfaceKey(node);
                if (!string.IsNullOrEmpty(childKey))
                {
                    // Child sub-page or sub-sub-page owns its own unique shaded background & outline!
                    return;
                }
            }

            DataGrid dg = node as DataGrid;
            if (dg != null)
            {
                dg.Background = pal.ShadedSurfaceBackground;
                dg.BorderBrush = pal.ShadedInnerCardBorder;
                dg.RowBackground = pal.ShadedDataGridRowBg;
                dg.AlternatingRowBackground = pal.ShadedDataGridAltRowBg;
                return;
            }

            Border bd = node as Border;
            if (bd != null && !ReferenceEquals(bd, topRoot))
            {
                if (GetIsAutoTintedCard(bd) ||
                    ReferenceEquals(bd.Background, WidgetTheme.BrushCardBg))
                {
                    SetIsAutoTintedCard(bd, true);
                    bd.Background = pal.ShadedInnerCardBackground;
                    bd.BorderBrush = pal.ShadedInnerCardBorder;
                }
            }

            ContentControl cc = node as ContentControl;
            if (cc != null && !(cc is Button) && cc.Content is DependencyObject)
            {
                TintChildGridsRecursive((DependencyObject)cc.Content, topRoot, pal, visited);
            }

            Decorator dec = node as Decorator;
            if (dec != null && dec.Child != null)
            {
                TintChildGridsRecursive(dec.Child, topRoot, pal, visited);
            }

            Panel panel = node as Panel;
            if (panel != null)
            {
                if (GetIsShadedCanvasTarget(panel))
                {
                    panel.Background = pal.ShadedCanvasBackground;
                }
                for (int i = 0; i < panel.Children.Count; i++)
                {
                    TintChildGridsRecursive(panel.Children[i], topRoot, pal, visited);
                }
            }
        }

        private static Color EnsureReadableAccent(Color pure, double shadeFactor, double brightFactor, bool isLightMode)
        {
            double h, s, v;
            SurfaceColorCatalog.RgbToHsv(pure.R, pure.G, pure.B, out h, out s, out v);
            byte ar, ag, ab;
            if (isLightMode)
            {
                double lv = WidgetTheme.ClampSafe(v * (0.48 + (0.26 * shadeFactor)), 0.30, 0.64);
                double ls = WidgetTheme.ClampSafe(Math.Max(s, 0.46), 0.0, 1.0);
                SurfaceColorCatalog.HsvToRgb(h, s < 0.08 ? s : ls, lv, out ar, out ag, out ab);
            }
            else
            {
                double dv = WidgetTheme.ClampSafe(Math.Max(0.80, v * (0.72 + (0.30 * shadeFactor)) * (0.90 + (0.10 * brightFactor))), 0.80, 0.98);
                double ds = WidgetTheme.ClampSafe(s * 0.86, 0.0, 0.92);
                SurfaceColorCatalog.HsvToRgb(h, ds, dv, out ar, out ag, out ab);
            }
            return Color.FromRgb(ar, ag, ab);
        }

        private static Color ScaleColor(Color c, double factor)
        {
            return Color.FromRgb(
                ClampByte(c.R * factor),
                ClampByte(c.G * factor),
                ClampByte(c.B * factor));
        }

        private static Color BlendRgb(Color baseCol, Color overlayCol, double alpha)
        {
            double a = WidgetTheme.ClampSafe(alpha, 0.0, 1.0);
            double inv = 1.0 - a;
            return Color.FromRgb(
                ClampByte((baseCol.R * inv) + (overlayCol.R * a)),
                ClampByte((baseCol.G * inv) + (overlayCol.G * a)),
                ClampByte((baseCol.B * inv) + (overlayCol.B * a)));
        }

        private static SolidColorBrush Freeze(Color c)
        {
            SolidColorBrush b = new SolidColorBrush(c);
            b.Freeze();
            return b;
        }

        private static byte ClampByte(double v)
        {
            if (v <= 0.0) return 0;
            if (v >= 255.0) return 255;
            return (byte)Math.Round(v);
        }
    }

    /// <summary>
    /// Smooth interactive 2D Circular HSV Hue-Saturation Color Wheel rendered natively via WriteableBitmap.
    /// Reflects live Shading brightness and supports click + drag crosshair selection.
    /// </summary>
    public sealed class HsvColorWheelControl : Grid
    {
        private const int WheelSizePx = 168;
        private readonly WriteableBitmap _wheelBitmap;
        private readonly Image _wheelImage;
        private readonly Canvas _overlayCanvas;
        private readonly Ellipse _reticleOuter;
        private readonly Ellipse _reticleInner;

        private double _hueDeg = 205.0;
        private double _satUnit = 0.78;
        private double _shadeDisplayUnit = 0.88;
        private int _lastRenderedShadeStep = -1;
        private bool _isDragging;

        public event Action<double, double, bool> ColorChangedByUser; // hueDeg, satUnit, isDragCompleted

        public double HueDegrees { get { return _hueDeg; } }
        public double SaturationUnit { get { return _satUnit; } }

        public HsvColorWheelControl()
        {
            Width = WheelSizePx;
            Height = WheelSizePx;
            HorizontalAlignment = HorizontalAlignment.Center;
            VerticalAlignment = VerticalAlignment.Center;
            Cursor = Cursors.Cross;
            Background = Brushes.Transparent;

            _wheelBitmap = new WriteableBitmap(WheelSizePx, WheelSizePx, 96.0, 96.0, PixelFormats.Bgra32, null);
            _wheelImage = new Image
            {
                Width = WheelSizePx,
                Height = WheelSizePx,
                Source = _wheelBitmap,
                Stretch = Stretch.Fill,
                IsHitTestVisible = false
            };
            Children.Add(_wheelImage);

            _overlayCanvas = new Canvas
            {
                Width = WheelSizePx,
                Height = WheelSizePx,
                IsHitTestVisible = false
            };
            _reticleOuter = new Ellipse
            {
                Width = 14,
                Height = 14,
                Stroke = Brushes.White,
                StrokeThickness = 2.0,
                Fill = Brushes.Transparent
            };
            _reticleInner = new Ellipse
            {
                Width = 10,
                Height = 10,
                Stroke = new SolidColorBrush(Color.FromRgb(10, 15, 28)),
                StrokeThickness = 1.4,
                Fill = Brushes.Transparent
            };
            _overlayCanvas.Children.Add(_reticleOuter);
            _overlayCanvas.Children.Add(_reticleInner);
            Children.Add(_overlayCanvas);

            RenderWheelBitmap(true);
            PositionReticle();

            MouseLeftButtonDown += OnWheelMouseDown;
            MouseMove += OnWheelMouseMove;
            MouseLeftButtonUp += OnWheelMouseUp;
        }

        public void SetColorProgrammatically(double hueDeg, double satUnit, double shadePct)
        {
            _hueDeg = ((hueDeg % 360.0) + 360.0) % 360.0;
            _satUnit = WidgetTheme.ClampSafe(satUnit, 0.0, 1.0);
            _shadeDisplayUnit = WidgetTheme.ClampSafe(0.32 + (0.68 * (shadePct / 100.0)), 0.32, 1.0);
            RenderWheelBitmap(false);
            PositionReticle();
        }

        private void OnWheelMouseDown(object sender, MouseButtonEventArgs e)
        {
            e.Handled = true;
            _isDragging = true;
            CaptureMouse();
            UpdateFromMousePoint(e.GetPosition(this), false);
        }

        private void OnWheelMouseMove(object sender, MouseEventArgs e)
        {
            if (!_isDragging) return;
            if (e.LeftButton != MouseButtonState.Pressed)
            {
                _isDragging = false;
                ReleaseMouseCapture();
                return;
            }
            UpdateFromMousePoint(e.GetPosition(this), false);
        }

        private void OnWheelMouseUp(object sender, MouseButtonEventArgs e)
        {
            if (!_isDragging) return;
            e.Handled = true;
            _isDragging = false;
            ReleaseMouseCapture();
            UpdateFromMousePoint(e.GetPosition(this), true);
        }

        private void UpdateFromMousePoint(Point pt, bool completed)
        {
            double cx = WheelSizePx * 0.5;
            double cy = WheelSizePx * 0.5;
            double radius = (WheelSizePx * 0.5) - 3.0;

            double dx = pt.X - cx;
            double dy = pt.Y - cy;
            double dist = Math.Sqrt((dx * dx) + (dy * dy));
            double sat = radius > 1.0 ? (dist / radius) : 0.0;
            if (sat > 1.0) sat = 1.0;

            double angRad = Math.Atan2(dy, dx);
            double deg = (angRad * 180.0 / Math.PI);
            if (deg < 0.0) deg += 360.0;

            _hueDeg = deg;
            _satUnit = sat;
            PositionReticle();

            if (ColorChangedByUser != null)
            {
                ColorChangedByUser(_hueDeg, _satUnit, completed);
            }
        }

        private void PositionReticle()
        {
            double cx = WheelSizePx * 0.5;
            double cy = WheelSizePx * 0.5;
            double radius = (WheelSizePx * 0.5) - 4.0;
            double rad = _hueDeg * Math.PI / 180.0;
            double rx = cx + (Math.Cos(rad) * (_satUnit * radius));
            double ry = cy + (Math.Sin(rad) * (_satUnit * radius));

            Canvas.SetLeft(_reticleOuter, rx - 7.0);
            Canvas.SetTop(_reticleOuter, ry - 7.0);
            Canvas.SetLeft(_reticleInner, rx - 5.0);
            Canvas.SetTop(_reticleInner, ry - 5.0);
        }

        private void RenderWheelBitmap(bool force)
        {
            int shadeStep = (int)Math.Round(_shadeDisplayUnit * 40.0);
            if (!force && shadeStep == _lastRenderedShadeStep) return;
            _lastRenderedShadeStep = shadeStep;

            int size = WheelSizePx;
            byte[] pixels = new byte[size * size * 4];
            double cx = size * 0.5;
            double cy = size * 0.5;
            double outerR = (size * 0.5) - 2.0;

            for (int y = 0; y < size; y++)
            {
                double dy = (y + 0.5) - cy;
                for (int x = 0; x < size; x++)
                {
                    double dx = (x + 0.5) - cx;
                    double dist = Math.Sqrt((dx * dx) + (dy * dy));
                    int idx = ((y * size) + x) * 4;

                    if (dist > outerR + 1.1)
                    {
                        pixels[idx] = 0;
                        pixels[idx + 1] = 0;
                        pixels[idx + 2] = 0;
                        pixels[idx + 3] = 0;
                        continue;
                    }

                    double sat = dist / outerR;
                    if (sat > 1.0) sat = 1.0;
                    double deg = Math.Atan2(dy, dx) * (180.0 / Math.PI);
                    if (deg < 0.0) deg += 360.0;

                    byte r, g, b;
                    SurfaceColorCatalog.HsvToRgb(deg, sat, _shadeDisplayUnit, out r, out g, out b);

                    double edgeCov = outerR + 1.0 - dist;
                    if (edgeCov > 1.0) edgeCov = 1.0;
                    if (edgeCov < 0.0) edgeCov = 0.0;

                    if (dist > outerR - 1.2)
                    {
                        double rimMix = WidgetTheme.ClampSafe((dist - (outerR - 1.2)) / 1.2, 0.0, 1.0) * 0.45;
                        r = (byte)Math.Round(r * (1.0 - rimMix));
                        g = (byte)Math.Round(g * (1.0 - rimMix));
                        b = (byte)Math.Round(b * (1.0 - rimMix));
                    }

                    byte a = (byte)Math.Round(edgeCov * 255.0);
                    pixels[idx] = b;
                    pixels[idx + 1] = g;
                    pixels[idx + 2] = r;
                    pixels[idx + 3] = a;
                }
            }

            _wheelBitmap.WritePixels(new Int32Rect(0, 0, size, size), pixels, size * 4, 0);
        }
    }

    public sealed class SurfaceColorTableRow : INotifyPropertyChanged
    {
        public event PropertyChangedEventHandler PropertyChanged;

        public string SurfaceKey { get; set; }
        public string Category { get; set; }
        public string AreaGroup { get; set; }
        public string DisplayName { get; set; }
        public void SetDisplayName(string text)
        {
            DisplayName = text;
            Raise("DisplayName");
        }
        public string LinkedMenuKey { get; set; }
        public string HexColor { get; set; }
        public double ShadePct { get; set; }
        public double OpacityPct { get; set; }
        public double BrightnessPct { get; set; }
        public bool IsDefault { get; set; }

        public string ShadeDisplay { get { return string.Format(CultureInfo.InvariantCulture, "{0:0}%", ShadePct); } }
        public string OpacityDisplay { get { return string.Format(CultureInfo.InvariantCulture, "{0:0}%", OpacityPct); } }
        public string BrightnessDisplay { get { return string.Format(CultureInfo.InvariantCulture, "{0:0}%", BrightnessPct); } }
        public string StateDisplay { get { return IsDefault ? "Default" : "Custom"; } }
        public bool CanResetRow { get { return !IsDefault; } }

        public Brush AccentSwatchBrush
        {
            get { return SurfaceThemePalette.Resolve(SurfaceKey).AccentForeground; }
        }

        public Brush ShadedBgSwatchBrush
        {
            get
            {
                SurfaceResolvedBrushes pal = SurfaceThemePalette.Resolve(SurfaceKey);
                if (SurfaceColorCatalog.IsTabBannerKey(SurfaceKey))
                {
                    return pal.TabBannerBackgroundBrush;
                }
                return pal.ShadedSurfaceBackground;
            }
        }

        public Brush ShadedBorderSwatchBrush
        {
            get
            {
                SurfaceResolvedBrushes pal = SurfaceThemePalette.Resolve(SurfaceKey);
                if (SurfaceColorCatalog.IsTabBannerKey(SurfaceKey))
                {
                    return pal.TabBannerBorderBrush;
                }
                return pal.ShadedSurfaceBorder;
            }
        }

        public Brush StateForegroundBrush
        {
            get { return IsDefault ? WidgetTheme.BrushTextMuted : WidgetTheme.BrushCyan; }
        }

        public void RefreshFromCurrentSettings()
        {
            SurfaceColorConfig cfg = UserDisplaySettings.Current.GetSurfaceColor(SurfaceKey);
            HexColor = cfg.HexColor;
            ShadePct = cfg.ShadePct;
            OpacityPct = cfg.OpacityPct;
            BrightnessPct = cfg.BrightnessPct;
            IsDefault = SurfaceColorCatalog.IsAtDefault(cfg);

            Raise("HexColor");
            Raise("ShadePct");
            Raise("OpacityPct");
            Raise("BrightnessPct");
            Raise("ShadeDisplay");
            Raise("OpacityDisplay");
            Raise("BrightnessDisplay");
            Raise("StateDisplay");
            Raise("CanResetRow");
            Raise("AccentSwatchBrush");
            Raise("ShadedBgSwatchBrush");
            Raise("ShadedBorderSwatchBrush");
            Raise("StateForegroundBrush");
        }

        private void Raise(string name)
        {
            PropertyChangedEventHandler h = PropertyChanged;
            if (h != null) h(this, new PropertyChangedEventArgs(name));
        }
    }

    /// <summary>
    /// Clean, tabular Settings sub-page for customizing every Tab Button Banner, Main Page, Sub-Page,
    /// Sub-Sub-Page, and Right-Click Menu Section (51 surfaces) via an interactive 2D HSV Color Wheel,
    /// Shading slider, Opacity slider, per-Page Brightness slider, and Hex code input.
    /// </summary>
    public sealed class SurfaceColorsSettingsEditorControl : Grid
    {
        private static readonly string[] CategoryFilterCodes = new string[]
        {
            "ALL",
            SurfaceColorCatalog.CategoryTabBanner,
            SurfaceColorCatalog.CategoryMainPage,
            SurfaceColorCatalog.CategorySubPage,
            SurfaceColorCatalog.CategorySubSubPage,
            SurfaceColorCatalog.CategoryMenuSection
        };
        private static readonly string[] CategoryFilterLabels = new string[]
        {
            "All (51)",
            "Tab Banners (3)",
            "Pages (12)",
            "Sub-Pages (16)",
            "Sub-Sub (14)",
            "Menus (6)"
        };
        private static readonly string[] CategoryFilterBaseLabels = new string[]
        {
            "All",
            "Tab Banners",
            "Pages",
            "Sub-Pages",
            "Sub-Sub",
            "Menus"
        };
        private static readonly string[] CategoryFilterSurfaceKeys = new string[]
        {
            "sub.settings.colors",
            "banner.main_tabs",
            "page.live",
            "sub.settings.display",
            "sub.heatmap.world",
            "menu.header"
        };

        private readonly Action<string> _setFooterNotice;
        private readonly ObservableCollection<SurfaceColorTableRow> _visibleRows = new ObservableCollection<SurfaceColorTableRow>();
        private readonly List<SurfaceColorTableRow> _allRows = new List<SurfaceColorTableRow>();

        private Border _topFilterBannerBorder;
        private Border _tableCardBorder;
        private Button[] _catFilterBtns;
        private Button _resetAllBtn;
        private string _activeCategoryFilter = "ALL";
        private int _activeLicenseTierLevel;
        private TextBox _searchBox;
        private CheckBox _chkSyncBannersTogether;
        private CheckBox _chkSyncMenuWithPages;
        private DataGrid _tableGrid;

        private SurfaceColorTableRow _selectedRow;
        private TextBlock _editorTargetTitle;
        private TextBlock _editorTargetMeta;
        private HsvColorWheelControl _colorWheel;
        private Slider _shadeSlider;
        private TextBlock _shadeValText;
        private Border _shadeGradientBar;
        private Slider _opacitySlider;
        private TextBlock _opacityValText;
        private Border _opacityGradientBar;
        private Slider _brightnessSlider;
        private TextBlock _brightnessValText;
        private Border _brightnessGradientBar;
        private TextBox _hexInputBox;
        private TextBlock _rgbReadoutText;

        // Live Dual Preview (Sky-Blue Tab Banner + Webpage/Notebook Tabs + Outlined Shaded Page + Menu Section)
        private Border _previewBannerStrip;
        private Button _previewTabBtn;
        private Button _previewInactiveTabBtn;
        private Border _previewPageBox;
        private TextBlock _previewPageCaption;
        private Border _previewMenuHdrBox;
        private TextBlock _previewMenuHdrTitle;
        private Border _previewMenuAccentBar;
        private Border _previewMenuBodyBox;
        private TextBlock _previewMenuItemText;

        private bool _suppressEditorEvents;
        private bool _isInteractiveControlGesture;
        private readonly DispatcherTimer _livePreviewThrottleTimer;
        private readonly DispatcherTimer _diskSaveDebounceTimer;
        private bool _pendingLiveApply;

        public DataGrid PrimaryGrid { get { return _tableGrid; } }
        public Button[] CategoryFilterButtons { get { return _catFilterBtns; } }
        public Action OnCategoryFilterChanged { get; set; }
        public string ActiveCategorySurfaceKey
        {
            get
            {
                for (int i = 0; i < CategoryFilterCodes.Length && i < CategoryFilterSurfaceKeys.Length; i++)
                {
                    if (string.Equals(_activeCategoryFilter, CategoryFilterCodes[i], StringComparison.OrdinalIgnoreCase))
                    {
                        return CategoryFilterSurfaceKeys[i];
                    }
                }
                return "sub.settings.colors";
            }
        }

        public SurfaceColorsSettingsEditorControl(Action<string> setFooterNotice)
        {
            _setFooterNotice = setFooterNotice;

            _livePreviewThrottleTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(16) };
            _livePreviewThrottleTimer.Tick += delegate
            {
                _livePreviewThrottleTimer.Stop();
                if (_pendingLiveApply)
                {
                    _pendingLiveApply = false;
                    PushCurrentWheelToSettings(false);
                }
            };

            _diskSaveDebounceTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(220) };
            _diskSaveDebounceTimer.Tick += delegate
            {
                _diskSaveDebounceTimer.Stop();
                _isInteractiveControlGesture = false;
                UserDisplaySettings.FlushCurrentToDisk();
            };

            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            BuildModelRows();
            BuildTopFilterAndSyncToolbar();
            BuildSplitTableAndWheelInspector();

            ApplyTableFilter();
            if (_visibleRows.Count > 0)
            {
                _tableGrid.SelectedIndex = 0;
            }
        }

        public void SelectCategoryFilter(string categoryCode)
        {
            _activeCategoryFilter = string.IsNullOrEmpty(categoryCode) ? "ALL" : categoryCode;
            SyncCategoryFilterButtons();
            ApplyTableFilter();
            if (OnCategoryFilterChanged != null) OnCategoryFilterChanged();
        }

        public void SetActiveLicenseTierLevel(int tierLevel)
        {
            int norm = tierLevel < 0 ? 0 : tierLevel;
            if (_activeLicenseTierLevel == norm) return;
            _activeLicenseTierLevel = norm;

            bool entAllowed = (_activeLicenseTierLevel <= 0 || _activeLicenseTierLevel >= 3);
            for (int i = 0; i < _allRows.Count; i++)
            {
                SurfaceColorTableRow r = _allRows[i];
                if (string.Equals(r.SurfaceKey, "menu.verification", StringComparison.OrdinalIgnoreCase))
                {
                    r.SetDisplayName(entAllowed
                        ? "Menu → Verification & AI Triage (Matches LLM)"
                        : "Menu → Verification & Deep Triage");
                }
            }
            if (_chkSyncMenuWithPages != null)
            {
                _chkSyncMenuWithPages.ToolTip = entAllowed
                    ? "When checked, editing Forensics, LLM, Blocked, Threat Vault, or Live Connections automatically harmonizes its matching Right-Click Menu section"
                    : (_activeLicenseTierLevel >= 2
                        ? "When checked, editing Forensics, Blocked, or Live Connections automatically harmonizes its matching Right-Click Menu section"
                        : "When checked, editing Blocked or Live Connections automatically harmonizes its matching Right-Click Menu section");
            }

            SyncCategoryFilterButtons();
            ApplyTableFilter();
        }

        private bool IsSurfaceRowVisibleForActiveTier(SurfaceColorTableRow row)
        {
            if (row == null) return false;
            if (_activeLicenseTierLevel <= 0 || _activeLicenseTierLevel >= 3) return true;
            return _activeLicenseTierLevel >= PqcLicenseManager.GetRequiredTierForSurfaceColorKey(row.SurfaceKey);
        }

        private void BuildModelRows()
        {
            _allRows.Clear();
            IList<SurfaceColorDescriptor> descs = SurfaceColorCatalog.GetAllDescriptors();
            for (int i = 0; i < descs.Count; i++)
            {
                SurfaceColorDescriptor d = descs[i];
                SurfaceColorTableRow row = new SurfaceColorTableRow
                {
                    SurfaceKey = d.Key,
                    Category = d.Category,
                    AreaGroup = d.AreaGroup,
                    DisplayName = d.DisplayName,
                    LinkedMenuKey = d.LinkedMenuKey
                };
                row.RefreshFromCurrentSettings();
                _allRows.Add(row);
            }
        }

        public void RefreshBannerAndCategoryChromeOnly()
        {
            SyncCategoryFilterButtons();
        }

        public void SyncFromSettings()
        {
            if (_isInteractiveControlGesture)
            {
                SyncCategoryFilterButtons();
                return;
            }
            _suppressEditorEvents = true;
            try
            {
                if (_chkSyncBannersTogether != null)
                {
                    _chkSyncBannersTogether.IsChecked = UserDisplaySettings.Current.SyncTabBannersTogether;
                }
                if (_chkSyncMenuWithPages != null)
                {
                    _chkSyncMenuWithPages.IsChecked = UserDisplaySettings.Current.SyncMenuColorsWithPages;
                }
                SyncCategoryFilterButtons();
                for (int i = 0; i < _allRows.Count; i++)
                {
                    _allRows[i].RefreshFromCurrentSettings();
                }
                SyncInspectorFromSelectedRow();
            }
            finally
            {
                _suppressEditorEvents = false;
            }
        }

        private void BuildTopFilterAndSyncToolbar()
        {
            _topFilterBannerBorder = new Border
            {
                BorderThickness = new Thickness(1.5),
                CornerRadius = new CornerRadius(6, 6, 0, 0),
                Padding = new Thickness(8, 4, 8, 0),
                Margin = new Thickness(0, 0, 0, 0)
            };
            SurfaceThemePalette.ApplyTabBannerStrip(_topFilterBannerBorder, "banner.subsub_tabs");

            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel filterRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Bottom };
            _catFilterBtns = new Button[CategoryFilterLabels.Length];
            for (int i = 0; i < CategoryFilterLabels.Length; i++)
            {
                int cap = i;
                Button b = WidgetTheme.MakeCardDeckTabButton(
                    CategoryFilterLabels[i],
                    WidgetTheme.BrushTextSecondary,
                    WidgetTheme.BrushCardBg,
                    WidgetTheme.BrushBorderBright,
                    new Thickness(8, 4, 8, 4));
                b.FontSize = 11.2;
                b.MinHeight = 29;
                b.Margin = new Thickness(0, 2, 3, 0);
                b.Click += delegate
                {
                    _activeCategoryFilter = CategoryFilterCodes[cap];
                    SyncCategoryFilterButtons();
                    ApplyTableFilter();
                    if (OnCategoryFilterChanged != null) OnCategoryFilterChanged();
                };
                _catFilterBtns[i] = b;
                filterRow.Children.Add(b);
            }

            _searchBox = new TextBox
            {
                Width = 148,
                MinHeight = 25,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(6, 2, 6, 2),
                Margin = new Thickness(6, 0, 0, 3),
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.2,
                VerticalAlignment = VerticalAlignment.Center,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = "Filter banners, pages, sub-pages, sub-sub-pages, or menu sections by name"
            };
            WidgetTheme.HardenTextInput(_searchBox, 64);
            _searchBox.TextChanged += delegate { ApplyTableFilter(); };
            filterRow.Children.Add(_searchBox);

            SetColumn(filterRow, 0);
            g.Children.Add(filterRow);

            StackPanel syncChecksRow = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(8, 0, 8, 3)
            };

            _chkSyncBannersTogether = WidgetTheme.MakeColoredCheckBox(
                "Sync Tab Banners",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushSoftWhite);
            _chkSyncBannersTogether.IsChecked = UserDisplaySettings.Current.SyncTabBannersTogether;
            _chkSyncBannersTogether.Margin = new Thickness(0, 0, 10, 0);
            _chkSyncBannersTogether.ToolTip = "When checked, editing any Tab Button Banner background applies that sky-blue / custom banner shade to Main Page, Sub-Page, and Sub-Sub-Page tab bars together";
            _chkSyncBannersTogether.Click += delegate
            {
                if (_suppressEditorEvents) return;
                bool syncBanners = _chkSyncBannersTogether.IsChecked == true;
                UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                {
                    s.SyncTabBannersTogether = syncBanners;
                });
            };
            syncChecksRow.Children.Add(_chkSyncBannersTogether);

            _chkSyncMenuWithPages = WidgetTheme.MakeColoredCheckBox(
                "Sync Page → Menu",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushSoftWhite);
            _chkSyncMenuWithPages.IsChecked = UserDisplaySettings.Current.SyncMenuColorsWithPages;
            _chkSyncMenuWithPages.Margin = new Thickness(0);
            _chkSyncMenuWithPages.ToolTip = "When checked, editing Forensics, LLM, Blocked, Threat Vault, or Live Connections automatically harmonizes its matching Right-Click Menu section";
            _chkSyncMenuWithPages.Click += delegate
            {
                if (_suppressEditorEvents) return;
                bool syncNow = _chkSyncMenuWithPages.IsChecked == true;
                UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                {
                    s.SyncMenuColorsWithPages = syncNow;
                });
            };
            syncChecksRow.Children.Add(_chkSyncMenuWithPages);

            SetColumn(syncChecksRow, 1);
            g.Children.Add(syncChecksRow);

            StackPanel rightBannerBtns = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 0, 3)
            };

            Button editSurfaceColsBtn = WidgetTheme.MakeEditColumnsButton(
                delegate { return _tableGrid; },
                _setFooterNotice,
                new Thickness(8, 3, 8, 3));
            editSurfaceColsBtn.MinHeight = 25;
            editSurfaceColsBtn.Margin = new Thickness(0, 0, 6, 0);
            rightBannerBtns.Children.Add(editSurfaceColsBtn);

            Button resetAllBtn = WidgetTheme.MakeTacticalButton(
                "↺ Reset All (" + SurfaceColorCatalog.GetAllDescriptors().Count.ToString(CultureInfo.InvariantCulture) + ")",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushCardAltBg,
                WidgetTheme.BrushAmber,
                new Thickness(9, 3, 9, 3));
            _resetAllBtn = resetAllBtn;
            resetAllBtn.MinHeight = 25;
            resetAllBtn.ToolTip = "Restore all Tab Banners, Main Pages, Sub-Pages, Sub-Sub-Pages, and Right-Click Menu sections to their curated +25% brighter defaults";
            resetAllBtn.Click += delegate
            {
                _isInteractiveControlGesture = false;
                UserDisplaySettings.UpdateLiveSurfaceColorFast(delegate(UserDisplaySettings s)
                {
                    s.ResetAllSurfaceColorsToDefaults();
                }, true);
                SyncFromSettings();
                if (_setFooterNotice != null)
                {
                    _setFooterNotice("Restored all Tab Banners, Pages, Sub-Pages, Sub-Sub-Pages, and Menu colors to default presets.");
                }
            };
            rightBannerBtns.Children.Add(resetAllBtn);

            SetColumn(rightBannerBtns, 2);
            g.Children.Add(rightBannerBtns);

            _topFilterBannerBorder.Child = g;
            SetRow(_topFilterBannerBorder, 0);
            Children.Add(_topFilterBannerBorder);
            SyncCategoryFilterButtons();
        }

        private void SyncCategoryFilterButtons()
        {
            if (_topFilterBannerBorder != null)
            {
                SurfaceThemePalette.ApplyTabBannerStrip(_topFilterBannerBorder, "banner.subsub_tabs");
            }
            if (_catFilterBtns == null) return;

            int totalAllowed = 0;
            int[] catCounts = new int[CategoryFilterCodes.Length];
            for (int r = 0; r < _allRows.Count; r++)
            {
                SurfaceColorTableRow row = _allRows[r];
                if (!IsSurfaceRowVisibleForActiveTier(row)) continue;
                totalAllowed++;
                for (int c = 1; c < CategoryFilterCodes.Length; c++)
                {
                    if (string.Equals(row.Category, CategoryFilterCodes[c], StringComparison.OrdinalIgnoreCase))
                    {
                        catCounts[c]++;
                        break;
                    }
                }
            }
            catCounts[0] = totalAllowed;

            for (int c = 1; c < CategoryFilterCodes.Length; c++)
            {
                if (catCounts[c] == 0 && string.Equals(_activeCategoryFilter, CategoryFilterCodes[c], StringComparison.OrdinalIgnoreCase))
                {
                    _activeCategoryFilter = "ALL";
                }
            }

            if (_resetAllBtn != null)
            {
                _resetAllBtn.Content = "↺ Reset All (" + totalAllowed + ")";
            }

            string activeSurfKey = "sub.settings.colors";
            for (int i = 0; i < _catFilterBtns.Length && i < CategoryFilterLabels.Length; i++)
            {
                if (_catFilterBtns[i] == null) continue;
                int cnt = catCounts[i];
                _catFilterBtns[i].Visibility = (i > 0 && cnt == 0) ? Visibility.Collapsed : Visibility.Visible;
                _catFilterBtns[i].Content = CategoryFilterBaseLabels[i] + " (" + cnt + ")";
                bool act = string.Equals(_activeCategoryFilter, CategoryFilterCodes[i], StringComparison.OrdinalIgnoreCase);
                string key = CategoryFilterSurfaceKeys[i];
                if (act) activeSurfKey = key;
                SurfaceThemePalette.StyleDropdownSubSubButton(_catFilterBtns[i], key, act);
            }
            if (_tableCardBorder != null)
            {
                SurfaceThemePalette.ApplyShadedSurfaceToContainer(_tableCardBorder, _tableCardBorder, activeSurfKey);
            }
        }

        private void BuildSplitTableAndWheelInspector()
        {
            Grid split = new Grid { Margin = new Thickness(0, 0, 0, 0) };
            split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.58, GridUnitType.Star), MinWidth = 480 });
            split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.0, GridUnitType.Star), MinWidth = 340, MaxWidth = 460 });

            // LEFT: Clean Categorized Table of All 51 Tab Banners, Pages, Sub-Pages, Sub-Sub-Pages & Menu Sections
            _tableCardBorder = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1.7),
                CornerRadius = new CornerRadius(0, 0, 6, 6),
                Padding = new Thickness(0)
            };

            _tableGrid = new DataGrid
            {
                BorderThickness = new Thickness(0),
                SelectionMode = DataGridSelectionMode.Single,
                SelectionUnit = DataGridSelectionUnit.FullRow
            };
            WidgetTheme.StyleDarkDataGrid(_tableGrid);
            _tableGrid.Columns.Add(WidgetTheme.MakeAutoCol("Type", "Category", true, 88, 122));
            _tableGrid.Columns.Add(WidgetTheme.MakeStarCol("Banner / Page / Sub-Page / Sub-Sub-Page / Menu", "DisplayName", false, 210));
            _tableGrid.Columns.Add(BuildDualSwatchPreviewColumn());
            _tableGrid.Columns.Add(WidgetTheme.MakeAutoCol("Hex", "HexColor", true, 72, 88));
            _tableGrid.Columns.Add(WidgetTheme.MakeRightAutoCol("Shade", "ShadeDisplay", "ShadePct", 56, 74));
            _tableGrid.Columns.Add(WidgetTheme.MakeRightAutoCol("Opacity", "OpacityDisplay", "OpacityPct", 58, 76));
            _tableGrid.Columns.Add(WidgetTheme.MakeRightAutoCol("Bright", "BrightnessDisplay", "BrightnessPct", 58, 76));
            _tableGrid.Columns.Add(BuildRowStateAndResetColumn());
            WidgetTheme.RegisterTableColumnManager(_tableGrid, "settings.surface_colors");

            _tableGrid.ItemsSource = _visibleRows;
            _tableGrid.SelectionChanged += delegate
            {
                SurfaceColorTableRow sel = _tableGrid.SelectedItem as SurfaceColorTableRow;
                if (sel != null)
                {
                    _selectedRow = sel;
                    SyncInspectorFromSelectedRow();
                }
            };
            _tableCardBorder.Child = _tableGrid;
            SetColumn(_tableCardBorder, 0);
            split.Children.Add(_tableCardBorder);

            // RIGHT: Interactive 2D HSV Color Wheel + Shading + Opacity + Brightness + Live Notebook Tab & Surface Preview Card
            Border inspectorCard = BuildColorWheelInspectorCard();
            SetColumn(inspectorCard, 2);
            split.Children.Add(inspectorCard);

            SetRow(split, 1);
            Children.Add(split);
            SyncCategoryFilterButtons();
        }

        private DataGridTemplateColumn BuildDualSwatchPreviewColumn()
        {
            FrameworkElementFactory outer = new FrameworkElementFactory(typeof(Border));
            outer.SetBinding(Border.BackgroundProperty, new Binding("ShadedBgSwatchBrush"));
            outer.SetBinding(Border.BorderBrushProperty, new Binding("ShadedBorderSwatchBrush"));
            outer.SetValue(Border.BorderThicknessProperty, new Thickness(1.5));
            outer.SetValue(Border.CornerRadiusProperty, new CornerRadius(5, 5, 2, 2));
            outer.SetValue(Border.PaddingProperty, new Thickness(6, 2.5, 8, 2.5));
            outer.SetValue(FrameworkElement.MarginProperty, new Thickness(4, 2, 4, 2));
            outer.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);

            FrameworkElementFactory row = new FrameworkElementFactory(typeof(StackPanel));
            row.SetValue(StackPanel.OrientationProperty, Orientation.Horizontal);
            row.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);

            FrameworkElementFactory dot = new FrameworkElementFactory(typeof(Border));
            dot.SetValue(FrameworkElement.WidthProperty, 11.0);
            dot.SetValue(FrameworkElement.HeightProperty, 11.0);
            dot.SetValue(Border.CornerRadiusProperty, new CornerRadius(5.5));
            dot.SetBinding(Border.BackgroundProperty, new Binding("AccentSwatchBrush"));
            dot.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 5, 0));
            dot.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            row.AppendChild(dot);

            FrameworkElementFactory lbl = new FrameworkElementFactory(typeof(TextBlock));
            lbl.SetValue(TextBlock.TextProperty, "Tab & Outline");
            lbl.SetValue(TextBlock.FontFamilyProperty, WidgetTheme.FontUi);
            lbl.SetValue(TextBlock.FontSizeProperty, 10.2);
            lbl.SetValue(TextBlock.FontWeightProperty, FontWeights.SemiBold);
            lbl.SetBinding(TextBlock.ForegroundProperty, new Binding("AccentSwatchBrush"));
            lbl.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            row.AppendChild(lbl);

            outer.AppendChild(row);

            DataTemplate dt = new DataTemplate { VisualTree = outer };
            return new DataGridTemplateColumn
            {
                Header = "Preview",
                CellTemplate = dt,
                Width = DataGridLength.Auto,
                MinWidth = 104
            };
        }

        private DataGridTemplateColumn BuildRowStateAndResetColumn()
        {
            FrameworkElementFactory row = new FrameworkElementFactory(typeof(StackPanel));
            row.SetValue(StackPanel.OrientationProperty, Orientation.Horizontal);
            row.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            row.SetValue(FrameworkElement.MarginProperty, new Thickness(5, 0, 5, 0));

            FrameworkElementFactory st = new FrameworkElementFactory(typeof(TextBlock));
            st.SetBinding(TextBlock.TextProperty, new Binding("StateDisplay"));
            st.SetBinding(TextBlock.ForegroundProperty, new Binding("StateForegroundBrush"));
            st.SetValue(TextBlock.FontFamilyProperty, WidgetTheme.FontMono);
            st.SetValue(TextBlock.FontSizeProperty, 10.2);
            st.SetValue(TextBlock.FontWeightProperty, FontWeights.SemiBold);
            st.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            st.SetValue(FrameworkElement.WidthProperty, 48.0);
            row.AppendChild(st);

            FrameworkElementFactory btn = new FrameworkElementFactory(typeof(Button));
            btn.SetValue(FrameworkElement.CursorProperty, Cursors.Hand);
            btn.SetValue(FrameworkElement.ToolTipProperty, "Reset this surface back to its default color, shading, opacity & brightness");
            btn.SetBinding(UIElement.IsEnabledProperty, new Binding("CanResetRow"));
            btn.SetValue(Control.TemplateProperty, BuildDarkInlineResetButtonTemplate());
            btn.AddHandler(Button.ClickEvent, new RoutedEventHandler(delegate(object s, RoutedEventArgs e)
            {
                e.Handled = true;
                Button b = s as Button;
                SurfaceColorTableRow r = b != null ? (b.DataContext as SurfaceColorTableRow) : null;
                if (r != null)
                {
                    ResetSingleRowToDefault(r);
                }
            }));
            row.AppendChild(btn);

            DataTemplate dt = new DataTemplate { VisualTree = row };
            return new DataGridTemplateColumn
            {
                Header = "Status",
                CellTemplate = dt,
                Width = DataGridLength.Auto,
                MinWidth = 84
            };
        }

        private static ControlTemplate BuildDarkInlineResetButtonTemplate()
        {
            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "RstBd";
            bd.SetValue(Border.BackgroundProperty, WidgetTheme.BrushCardAltBg);
            bd.SetValue(Border.BorderBrushProperty, WidgetTheme.BrushBorder);
            bd.SetValue(Border.BorderThicknessProperty, new Thickness(1));
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(4));
            bd.SetValue(Border.PaddingProperty, new Thickness(6, 1, 6, 1));

            FrameworkElementFactory txt = new FrameworkElementFactory(typeof(TextBlock));
            txt.Name = "RstTxt";
            txt.SetValue(TextBlock.TextProperty, "↺");
            txt.SetValue(TextBlock.FontFamilyProperty, WidgetTheme.FontUi);
            txt.SetValue(TextBlock.FontSizeProperty, 10.5);
            txt.SetValue(TextBlock.FontWeightProperty, FontWeights.Bold);
            txt.SetValue(TextBlock.ForegroundProperty, WidgetTheme.BrushAmberBright);
            txt.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            txt.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            bd.AppendChild(txt);

            ControlTemplate tmpl = new ControlTemplate(typeof(Button));
            tmpl.VisualTree = bd;

            Trigger disabledTrig = new Trigger { Property = UIElement.IsEnabledProperty, Value = false };
            disabledTrig.Setters.Add(new Setter(UIElement.OpacityProperty, 0.30, "RstBd"));
            disabledTrig.Setters.Add(new Setter(TextBlock.ForegroundProperty, WidgetTheme.BrushTextMuted, "RstTxt"));
            tmpl.Triggers.Add(disabledTrig);

            MultiTrigger hoverTrig = new MultiTrigger();
            hoverTrig.Conditions.Add(new Condition(UIElement.IsMouseOverProperty, true));
            hoverTrig.Conditions.Add(new Condition(UIElement.IsEnabledProperty, true));
            hoverTrig.Setters.Add(new Setter(Border.BorderBrushProperty, WidgetTheme.BrushAmberBright, "RstBd"));
            hoverTrig.Setters.Add(new Setter(Border.BackgroundProperty, WidgetTheme.BrushAmberDim, "RstBd"));
            tmpl.Triggers.Add(hoverTrig);

            return tmpl;
        }

        private Border BuildColorWheelInspectorCard()
        {
            Border card = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1.5),
                CornerRadius = new CornerRadius(0, 0, 6, 6),
                Padding = new Thickness(12, 9, 12, 9)
            };

            ScrollViewer sv = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
            };

            StackPanel sp = new StackPanel();

            _editorTargetTitle = WidgetTheme.MakeSingleLineText("Forensics", 12.6, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontUi);
            _editorTargetMeta = WidgetTheme.MakeSingleLineText("MAIN PAGE · Linked to Menu → Forensic Analysis", 10.1, FontWeights.SemiBold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
            _editorTargetMeta.Margin = new Thickness(0, 1, 0, 7);
            sp.Children.Add(_editorTargetTitle);
            sp.Children.Add(_editorTargetMeta);

            // Color Wheel + Hex/Quick-Presets Side-by-Side Row
            Grid wheelRow = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            wheelRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            wheelRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            wheelRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _colorWheel = new HsvColorWheelControl();
            _colorWheel.ColorChangedByUser += delegate(double hue, double sat, bool completed)
            {
                if (_suppressEditorEvents || _selectedRow == null) return;
                OnWheelHueSatInteractiveEdit(hue, sat, _shadeSlider.Value, _opacitySlider.Value, _brightnessSlider.Value, completed);
            };
            SetColumn(_colorWheel, 0);
            wheelRow.Children.Add(_colorWheel);

            StackPanel rightHexCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            rightHexCol.Children.Add(WidgetTheme.MakeSingleLineText("HEX COLOR (#RRGGBB)", 9.9, FontWeights.Bold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono));

            Grid hexBar = new Grid { Margin = new Thickness(0, 3, 0, 3) };
            hexBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hexBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _hexInputBox = new TextBox
            {
                MinHeight = 26,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(7, 2.5, 7, 2.5),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.8,
                VerticalContentAlignment = VerticalAlignment.Center
            };
            WidgetTheme.HardenTextInput(_hexInputBox, 9);
            _hexInputBox.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Key == Key.Enter)
                {
                    e.Handled = true;
                    ApplyHexTextInput();
                }
            };
            SetColumn(_hexInputBox, 0);
            hexBar.Children.Add(_hexInputBox);

            Button applyHexBtn = WidgetTheme.MakeTacticalButton("Set", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(9, 2.5, 9, 2.5));
            applyHexBtn.MinHeight = 26;
            applyHexBtn.Margin = new Thickness(5, 0, 0, 0);
            applyHexBtn.Click += delegate { ApplyHexTextInput(); };
            SetColumn(applyHexBtn, 1);
            hexBar.Children.Add(applyHexBtn);
            rightHexCol.Children.Add(hexBar);

            _rgbReadoutText = WidgetTheme.MakeSingleLineText("RGB(59, 130, 246)", 9.9, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
            _rgbReadoutText.Margin = new Thickness(0, 0, 0, 6);
            rightHexCol.Children.Add(_rgbReadoutText);

            rightHexCol.Children.Add(WidgetTheme.MakeSingleLineText("QUICK SWATCHES (SKY BLUE + PALETTE)", 9.6, FontWeights.Bold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono));
            WrapPanel swatches = new WrapPanel { Margin = new Thickness(0, 3, 0, 5) };
            string[] presetHexes = new string[]
            {
                "#9EFFF8", "#10B981", "#3B82F6", "#8B5CF6", "#EC4899",
                "#F43F5E", "#F97316", "#F59E0B", "#14B8A6", "#94A3B8"
            };
            for (int i = 0; i < presetHexes.Length; i++)
            {
                string pHex = presetHexes[i];
                byte sr, sg, sb;
                SurfaceColorCatalog.TryParseHexRgb(pHex, out sr, out sg, out sb);
                Border sw = new Border
                {
                    Width = 17,
                    Height = 17,
                    CornerRadius = new CornerRadius(4),
                    Background = new SolidColorBrush(Color.FromRgb(sr, sg, sb)),
                    BorderBrush = WidgetTheme.BrushBorderBright,
                    BorderThickness = new Thickness(1),
                    Margin = new Thickness(0, 0, 4, 4),
                    Cursor = Cursors.Hand,
                    ToolTip = "Apply " + pHex
                };
                SurfaceThemePalette.SetExcludeFromSurfaceTint(sw, true);
                sw.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e)
                {
                    e.Handled = true;
                    _hexInputBox.Text = pHex;
                    ApplyHexTextInput();
                };
                swatches.Children.Add(sw);
            }
            rightHexCol.Children.Add(swatches);

            Button resetSelBtn = WidgetTheme.MakeTacticalButton("↺ Reset Selected Surface", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2.5, 8, 2.5));
            resetSelBtn.MinHeight = 24;
            resetSelBtn.HorizontalAlignment = HorizontalAlignment.Left;
            resetSelBtn.Click += delegate
            {
                if (_selectedRow != null) ResetSingleRowToDefault(_selectedRow);
            };
            rightHexCol.Children.Add(resetSelBtn);

            SetColumn(rightHexCol, 2);
            wheelRow.Children.Add(rightHexCol);
            sp.Children.Add(wheelRow);

            // 1. SHADING SLIDER (18% .. 100%)
            sp.Children.Add(BuildLabeledGradientSlider(
                "1 · SHADING / COLOR DEPTH",
                SurfaceColorCatalog.MinShadePct,
                SurfaceColorCatalog.MaxShadePct,
                72.0,
                "Controls color shading depth (lower = deeper dark shade, higher = vivid pure tone)",
                out _shadeSlider,
                out _shadeValText,
                out _shadeGradientBar,
                delegate(double v)
                {
                    if (_suppressEditorEvents || _selectedRow == null) return;
                    _shadeValText.Text = string.Format(CultureInfo.InvariantCulture, "{0:0}%", v);
                    _colorWheel.SetColorProgrammatically(_colorWheel.HueDegrees, _colorWheel.SaturationUnit, v);
                    OnSliderOnlyInteractiveEdit(v, _opacitySlider.Value, _brightnessSlider.Value);
                }));

            // 2. OPACITY SLIDER (4% .. 60%)
            sp.Children.Add(BuildLabeledGradientSlider(
                "2 · BACKGROUND SHADE OPACITY",
                SurfaceColorCatalog.MinOpacityPct,
                SurfaceColorCatalog.MaxOpacityPct,
                14.0,
                "Controls shaded background tint strength across the tab banner, page, sub-page, sub-sub-page, or menu section",
                out _opacitySlider,
                out _opacityValText,
                out _opacityGradientBar,
                delegate(double v)
                {
                    if (_suppressEditorEvents || _selectedRow == null) return;
                    _opacityValText.Text = string.Format(CultureInfo.InvariantCulture, "{0:0}%", v);
                    OnSliderOnlyInteractiveEdit(_shadeSlider.Value, v, _brightnessSlider.Value);
                }));

            // 3. PER-PAGE / PER-SURFACE BRIGHTNESS SLIDER (50% .. 180%, Default 125%)
            sp.Children.Add(BuildLabeledGradientSlider(
                "3 · PAGE / SURFACE BRIGHTNESS",
                SurfaceColorCatalog.MinSurfaceBrightnessPct,
                SurfaceColorCatalog.MaxSurfaceBrightnessPct,
                SurfaceColorCatalog.DefaultSurfaceBrightnessPct,
                "Per-page brightness control (50% dimmed night tint up to 180% vivid boost; default 125%)",
                out _brightnessSlider,
                out _brightnessValText,
                out _brightnessGradientBar,
                delegate(double v)
                {
                    if (_suppressEditorEvents || _selectedRow == null) return;
                    _brightnessValText.Text = string.Format(CultureInfo.InvariantCulture, "{0:0}%", v);
                    OnSliderOnlyInteractiveEdit(_shadeSlider.Value, _opacitySlider.Value, v);
                }));

            // LIVE PREVIEW (Sky-Blue Tab Banner + Webpage/Notebook Tabs + Outlined Shaded Page + Right-Click Menu)
            sp.Children.Add(WidgetTheme.MakeSingleLineText("LIVE NOTEBOOK TAB, OUTLINE & SURFACE PREVIEW", 9.8, FontWeights.Bold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono));

            StackPanel tabAndPageWrap = new StackPanel { Margin = new Thickness(0, 3, 0, 6) };
            _previewBannerStrip = new Border
            {
                CornerRadius = new CornerRadius(6, 6, 0, 0),
                BorderThickness = new Thickness(1.5, 1.5, 1.5, 0),
                Padding = new Thickness(8, 4, 8, 0)
            };
            SurfaceThemePalette.SetExcludeFromSurfaceTint(_previewBannerStrip, true);

            StackPanel prevTabsRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Bottom };
            _previewTabBtn = WidgetTheme.MakeCardDeckTabButton("Selected Tab", WidgetTheme.BrushCyan, WidgetTheme.BrushCardBg, WidgetTheme.BrushCyan, new Thickness(10, 4, 10, 4));
            _previewTabBtn.FontSize = 11.2;
            _previewTabBtn.MinHeight = 28;
            _previewTabBtn.IsHitTestVisible = false;
            prevTabsRow.Children.Add(_previewTabBtn);

            _previewInactiveTabBtn = WidgetTheme.MakeCardDeckTabButton("Sibling Tab", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardBg, WidgetTheme.BrushBorderBright, new Thickness(10, 4, 10, 4));
            _previewInactiveTabBtn.FontSize = 11.2;
            _previewInactiveTabBtn.MinHeight = 28;
            _previewInactiveTabBtn.IsHitTestVisible = false;
            prevTabsRow.Children.Add(_previewInactiveTabBtn);

            _previewBannerStrip.Child = prevTabsRow;
            tabAndPageWrap.Children.Add(_previewBannerStrip);

            _previewPageBox = new Border
            {
                CornerRadius = new CornerRadius(0, 0, 6, 6),
                BorderThickness = new Thickness(1.8),
                Padding = new Thickness(10, 7, 10, 7)
            };
            SurfaceThemePalette.SetExcludeFromSurfaceTint(_previewPageBox, true);

            _previewPageCaption = WidgetTheme.MakeSingleLineText(
                "Matching colored outline & +25% brighter shaded background.",
                10.4,
                FontWeights.SemiBold,
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.FontUi);
            _previewPageBox.Child = _previewPageCaption;
            tabAndPageWrap.Children.Add(_previewPageBox);
            sp.Children.Add(tabAndPageWrap);

            // Live Menu Section Preview
            StackPanel menuPrevWrap = new StackPanel();
            _previewMenuHdrBox = new Border
            {
                CornerRadius = new CornerRadius(6, 6, 0, 0),
                BorderThickness = new Thickness(1.4, 1.4, 1.4, 0),
                Padding = new Thickness(9, 4, 9, 3.5)
            };
            SurfaceThemePalette.SetExcludeFromSurfaceTint(_previewMenuHdrBox, true);

            StackPanel mHdrRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _previewMenuAccentBar = new Border
            {
                Width = 3,
                Height = 12,
                CornerRadius = new CornerRadius(1.5),
                Margin = new Thickness(0, 0, 7, 0)
            };
            SurfaceThemePalette.SetExcludeFromSurfaceTint(_previewMenuAccentBar, true);
            _previewMenuHdrTitle = WidgetTheme.MakeSingleLineText("RIGHT-CLICK MENU SECTION HEADER", 10.6, FontWeights.Bold, WidgetTheme.BrushSoftWhite, WidgetTheme.FontMono);
            mHdrRow.Children.Add(_previewMenuAccentBar);
            mHdrRow.Children.Add(_previewMenuHdrTitle);
            _previewMenuHdrBox.Child = mHdrRow;
            menuPrevWrap.Children.Add(_previewMenuHdrBox);

            _previewMenuBodyBox = new Border
            {
                CornerRadius = new CornerRadius(0, 0, 6, 6),
                BorderThickness = new Thickness(1.4, 0, 1.4, 1.4),
                Padding = new Thickness(10, 5, 10, 5)
            };
            SurfaceThemePalette.SetExcludeFromSurfaceTint(_previewMenuBodyBox, true);
            _previewMenuItemText = WidgetTheme.MakeSingleLineText("❖ Example Forensic / Firewall Menu Option", 11.1, FontWeights.SemiBold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi);
            _previewMenuBodyBox.Child = _previewMenuItemText;
            menuPrevWrap.Children.Add(_previewMenuBodyBox);
            sp.Children.Add(menuPrevWrap);

            sv.Content = sp;
            card.Child = sv;
            return card;
        }

        private UIElement BuildLabeledGradientSlider(
            string label,
            double min,
            double max,
            double initial,
            string tooltip,
            out Slider slider,
            out TextBlock valText,
            out Border gradPreviewBar,
            Action<double> onChanged)
        {
            StackPanel block = new StackPanel { Margin = new Thickness(0, 0, 0, 6) };
            Grid top = new Grid();
            top.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            top.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock lbl = WidgetTheme.MakeSingleLineText(label, 9.8, FontWeights.Bold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            SetColumn(lbl, 0);
            top.Children.Add(lbl);

            valText = WidgetTheme.MakeSingleLineText(string.Format(CultureInfo.InvariantCulture, "{0:0}%", initial), 10.4, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            SetColumn(valText, 1);
            top.Children.Add(valText);
            block.Children.Add(top);

            gradPreviewBar = new Border
            {
                Height = 6,
                CornerRadius = new CornerRadius(3),
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 2.5, 0, 1.5)
            };
            SurfaceThemePalette.SetExcludeFromSurfaceTint(gradPreviewBar, true);
            block.Children.Add(gradPreviewBar);

            slider = new Slider
            {
                Minimum = min,
                Maximum = max,
                Value = initial,
                TickFrequency = 1.0,
                IsSnapToTickEnabled = true,
                SmallChange = 1.0,
                LargeChange = 5.0,
                Cursor = Cursors.Hand,
                ToolTip = tooltip
            };
            Slider capSlider = slider;
            slider.ValueChanged += delegate
            {
                if (onChanged != null) onChanged(capSlider.Value);
            };
            slider.PreviewMouseLeftButtonUp += delegate
            {
                ScheduleDebouncedDiskSave();
            };
            block.Children.Add(slider);
            return block;
        }

        private void ApplyTableFilter()
        {
            string q = (_searchBox != null ? (_searchBox.Text ?? "") : "").Trim();
            string prevKey = _selectedRow != null ? _selectedRow.SurfaceKey : null;

            _visibleRows.Clear();
            SurfaceColorTableRow matchPrev = null;
            for (int i = 0; i < _allRows.Count; i++)
            {
                SurfaceColorTableRow r = _allRows[i];
                if (!IsSurfaceRowVisibleForActiveTier(r))
                {
                    continue;
                }
                if (_activeCategoryFilter != "ALL" &&
                    !string.Equals(r.Category, _activeCategoryFilter, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                if (!string.IsNullOrEmpty(q) &&
                    r.DisplayName.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 &&
                    r.AreaGroup.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 &&
                    r.Category.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 &&
                    r.HexColor.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0)
                {
                    continue;
                }
                _visibleRows.Add(r);
                if (prevKey != null && string.Equals(r.SurfaceKey, prevKey, StringComparison.OrdinalIgnoreCase))
                {
                    matchPrev = r;
                }
            }

            if (_tableGrid != null)
            {
                if (matchPrev != null)
                {
                    _tableGrid.SelectedItem = matchPrev;
                }
                else if (_visibleRows.Count > 0)
                {
                    _tableGrid.SelectedIndex = 0;
                }
            }
        }

        private void SyncInspectorFromSelectedRow()
        {
            if (_selectedRow == null) return;
            _suppressEditorEvents = true;
            try
            {
                SurfaceColorConfig cfg = UserDisplaySettings.Current.GetSurfaceColor(_selectedRow.SurfaceKey);
                _editorTargetTitle.Text = _selectedRow.DisplayName;
                string linkNote = (!string.IsNullOrEmpty(_selectedRow.LinkedMenuKey) && UserDisplaySettings.Current.SyncMenuColorsWithPages)
                    ? (" · Linked to " + SurfaceColorCatalog.GetDescriptor(_selectedRow.LinkedMenuKey).DisplayName)
                    : "";
                _editorTargetMeta.Text = _selectedRow.Category.ToUpperInvariant() + " · " + _selectedRow.AreaGroup + linkNote;

                byte r, g, b;
                SurfaceColorCatalog.TryParseHexRgb(cfg.HexColor, out r, out g, out b);
                double h, s, v;
                SurfaceColorCatalog.RgbToHsv(r, g, b, out h, out s, out v);

                _shadeSlider.Value = cfg.ShadePct;
                _shadeValText.Text = string.Format(CultureInfo.InvariantCulture, "{0:0}%", cfg.ShadePct);
                _opacitySlider.Value = cfg.OpacityPct;
                _opacityValText.Text = string.Format(CultureInfo.InvariantCulture, "{0:0}%", cfg.OpacityPct);
                _brightnessSlider.Value = cfg.BrightnessPct;
                _brightnessValText.Text = string.Format(CultureInfo.InvariantCulture, "{0:0}%", cfg.BrightnessPct);
                _colorWheel.SetColorProgrammatically(h, s, cfg.ShadePct);

                _hexInputBox.Text = cfg.HexColor;
                _rgbReadoutText.Text = string.Format(CultureInfo.InvariantCulture, "RGB({0}, {1}, {2})", r, g, b);
                UpdateLiveInspectorPreview(cfg.SurfaceKey, cfg.HexColor, cfg.ShadePct, cfg.OpacityPct, cfg.BrightnessPct);
            }
            finally
            {
                _suppressEditorEvents = false;
            }
        }

        private void ApplyHexTextInput()
        {
            if (_selectedRow == null || _hexInputBox == null) return;
            byte r, g, b;
            if (!SurfaceColorCatalog.TryParseHexRgb(_hexInputBox.Text, out r, out g, out b))
            {
                if (_setFooterNotice != null)
                {
                    _setFooterNotice("Enter a valid 6-digit hex color (e.g. #58C6FF).");
                }
                return;
            }
            string cleanHex = SurfaceColorCatalog.FormatHexRgb(r, g, b);
            double shade = _shadeSlider.Value;
            double opac = _opacitySlider.Value;
            double bright = _brightnessSlider.Value;

            _isInteractiveControlGesture = false;
            UserDisplaySettings.UpdateLiveSurfaceColorFast(delegate(UserDisplaySettings s)
            {
                s.SetSurfaceColor(_selectedRow.SurfaceKey, cleanHex, shade, opac, bright);
            }, true);
            RefreshAffectedRowsAndPreview(_selectedRow.SurfaceKey);
            SyncInspectorFromSelectedRow();
            if (_setFooterNotice != null)
            {
                _setFooterNotice(string.Format(
                    "Updated {0} -> {1} (Shade {2:0}%, Opacity {3:0}%, Brightness {4:0}%).",
                    _selectedRow.DisplayName, cleanHex, shade, opac, bright));
            }
        }

        private void OnWheelHueSatInteractiveEdit(double hueDeg, double satUnit, double shadePct, double opacityPct, double brightnessPct, bool dragCompleted)
        {
            if (_selectedRow == null) return;
            _isInteractiveControlGesture = !dragCompleted;

            byte r, g, b;
            SurfaceColorCatalog.HsvToRgb(hueDeg, satUnit, 1.0, out r, out g, out b);
            string hex = SurfaceColorCatalog.FormatHexRgb(r, g, b);

            _suppressEditorEvents = true;
            _hexInputBox.Text = hex;
            _rgbReadoutText.Text = string.Format(CultureInfo.InvariantCulture, "RGB({0}, {1}, {2})", r, g, b);
            _suppressEditorEvents = false;

            UpdateLiveInspectorPreview(_selectedRow.SurfaceKey, hex, shadePct, opacityPct, brightnessPct);

            if (dragCompleted)
            {
                _livePreviewThrottleTimer.Stop();
                _pendingLiveApply = false;
                PushCurrentWheelToSettings(true);
            }
            else
            {
                _pendingLiveApply = true;
                if (!_livePreviewThrottleTimer.IsEnabled)
                {
                    _livePreviewThrottleTimer.Start();
                }
                ScheduleDebouncedDiskSave();
            }
        }

        private void OnSliderOnlyInteractiveEdit(double shadePct, double opacityPct, double brightnessPct)
        {
            if (_selectedRow == null) return;
            _isInteractiveControlGesture = true;

            string keepHex = SurfaceColorCatalog.NormalizeHexColor(_hexInputBox.Text, _selectedRow.HexColor);
            UpdateLiveInspectorPreview(_selectedRow.SurfaceKey, keepHex, shadePct, opacityPct, brightnessPct);

            _pendingLiveApply = true;
            if (!_livePreviewThrottleTimer.IsEnabled)
            {
                _livePreviewThrottleTimer.Start();
            }
            ScheduleDebouncedDiskSave();
        }

        private void PushCurrentWheelToSettings(bool persistToDiskNow)
        {
            if (_selectedRow == null) return;
            string key = _selectedRow.SurfaceKey;
            string hex = _hexInputBox.Text;
            double shade = _shadeSlider.Value;
            double opac = _opacitySlider.Value;
            double bright = _brightnessSlider.Value;

            UserDisplaySettings.UpdateLiveSurfaceColorFast(delegate(UserDisplaySettings s)
            {
                s.SetSurfaceColor(key, hex, shade, opac, bright);
            }, persistToDiskNow);
            RefreshAffectedRowsAndPreview(key);
        }

        private void ScheduleDebouncedDiskSave()
        {
            _diskSaveDebounceTimer.Stop();
            _diskSaveDebounceTimer.Start();
        }

        private void ResetSingleRowToDefault(SurfaceColorTableRow row)
        {
            if (row == null) return;
            _isInteractiveControlGesture = false;
            string key = row.SurfaceKey;
            UserDisplaySettings.UpdateLiveSurfaceColorFast(delegate(UserDisplaySettings s)
            {
                s.ResetSurfaceColorToDefault(key);
            }, true);
            RefreshAffectedRowsAndPreview(key);
            SyncInspectorFromSelectedRow();
            if (_setFooterNotice != null)
            {
                _setFooterNotice("Reset " + row.DisplayName + " to default color, shading, opacity, and brightness.");
            }
        }

        private void RefreshAffectedRowsAndPreview(string editedKey)
        {
            bool editedIsBanner = SurfaceColorCatalog.IsTabBannerKey(editedKey);
            bool syncBanners = UserDisplaySettings.Current.SyncTabBannersTogether;
            bool syncMenus = UserDisplaySettings.Current.SyncMenuColorsWithPages;
            string linkedMenu = !string.IsNullOrEmpty(editedKey)
                ? SurfaceColorCatalog.GetDescriptor(editedKey).LinkedMenuKey
                : "";

            for (int i = 0; i < _allRows.Count; i++)
            {
                SurfaceColorTableRow r = _allRows[i];
                if (string.IsNullOrEmpty(editedKey) ||
                    string.Equals(r.SurfaceKey, editedKey, StringComparison.OrdinalIgnoreCase) ||
                    (editedIsBanner && syncBanners && SurfaceColorCatalog.IsTabBannerKey(r.SurfaceKey)) ||
                    (syncMenus && !string.IsNullOrEmpty(linkedMenu) && string.Equals(r.SurfaceKey, linkedMenu, StringComparison.OrdinalIgnoreCase)))
                {
                    r.RefreshFromCurrentSettings();
                }
            }
            if (_selectedRow != null)
            {
                SurfaceColorConfig cfg = UserDisplaySettings.Current.GetSurfaceColor(_selectedRow.SurfaceKey);
                UpdateLiveInspectorPreview(cfg.SurfaceKey, cfg.HexColor, cfg.ShadePct, cfg.OpacityPct, cfg.BrightnessPct);
            }
        }

        private void UpdateLiveInspectorPreview(string surfaceKey, string hexColor, double shadePct, double opacityPct, double brightnessPct)
        {
            UserDisplaySettings cur = UserDisplaySettings.Current;
            SurfaceResolvedBrushes pal = SurfaceThemePalette.BuildBrushes(
                surfaceKey,
                hexColor,
                shadePct,
                opacityPct,
                brightnessPct,
                cur.IsLightMode,
                cur.DashboardBrightnessPct);

            bool isBanner = SurfaceColorCatalog.IsTabBannerKey(surfaceKey);
            SurfaceResolvedBrushes bannerPal = isBanner ? pal : SurfaceThemePalette.ResolveForSettings("banner.main_tabs", cur);
            SurfaceResolvedBrushes pagePal = isBanner ? SurfaceThemePalette.ResolveForSettings("page.forensics", cur) : pal;

            _editorTargetTitle.Foreground = pal.AccentForeground;

            // 1. Shading Gradient Bar
            LinearGradientBrush shadeGrad = new LinearGradientBrush(
                Color.FromRgb((byte)(pal.PureColor.R * 0.18), (byte)(pal.PureColor.G * 0.18), (byte)(pal.PureColor.B * 0.18)),
                pal.PureColor,
                0.0);
            shadeGrad.Freeze();
            _shadeGradientBar.Background = shadeGrad;

            // 2. Opacity Gradient Bar
            Color baseBg = cur.IsLightMode ? Color.FromRgb(248, 250, 252) : Color.FromRgb(11, 17, 32);
            LinearGradientBrush opacGrad = new LinearGradientBrush(baseBg, pal.ShadedRgbColor, 0.0);
            opacGrad.Freeze();
            _opacityGradientBar.Background = opacGrad;

            // 3. Brightness Gradient Bar
            Color dimCol = Color.FromRgb((byte)(pal.ShadedRgbColor.R * 0.45), (byte)(pal.ShadedRgbColor.G * 0.45), (byte)(pal.ShadedRgbColor.B * 0.45));
            Color brightCol = Color.FromRgb(
                (byte)Math.Min(255, (int)(pal.PureColor.R * 1.15) + 32),
                (byte)Math.Min(255, (int)(pal.PureColor.G * 1.15) + 32),
                (byte)Math.Min(255, (int)(pal.PureColor.B * 1.15) + 32));
            LinearGradientBrush brightGrad = new LinearGradientBrush(dimCol, brightCol, 0.0);
            brightGrad.Freeze();
            _brightnessGradientBar.Background = brightGrad;

            // Update Sky-Blue Banner + Notebook Tabs + Outlined Page Preview
            _previewBannerStrip.Background = bannerPal.TabBannerBackgroundBrush;
            _previewBannerStrip.BorderBrush = bannerPal.TabBannerBorderBrush;

            _previewTabBtn.Content = _selectedRow != null ? _selectedRow.DisplayName : "Active Tab";
            _previewTabBtn.Background = pagePal.ActiveTabFillBrush;
            _previewTabBtn.BorderBrush = pagePal.ActiveTabOutlineBrush;
            _previewTabBtn.Foreground = pagePal.AccentForeground;
            _previewTabBtn.FontWeight = FontWeights.Bold;
            SurfaceThemePalette.SetTabBottomIndicatorBrush(_previewTabBtn, pagePal.ActiveUnderlineBrush);

            SurfaceResolvedBrushes sibPal = SurfaceThemePalette.ResolveForSettings("page.live", cur);
            _previewInactiveTabBtn.Background = sibPal.InactiveSubTabFillBrush;
            _previewInactiveTabBtn.BorderBrush = sibPal.InactiveSubTabBorder;
            _previewInactiveTabBtn.Foreground = sibPal.InactiveSubTabForeground;
            SurfaceThemePalette.SetTabBottomIndicatorBrush(_previewInactiveTabBtn, sibPal.InactiveBottomShelfBrush);

            _previewPageBox.Background = pagePal.ShadedSurfaceBackground;
            _previewPageBox.BorderBrush = pagePal.ShadedSurfaceBorder;
            _previewPageCaption.Foreground = WidgetTheme.BrushTextPrimary;

            // Update Right-Click Menu Section Preview
            _previewMenuHdrBox.Background = pal.MenuSectionHeaderBackground;
            _previewMenuHdrBox.BorderBrush = pal.MenuSectionBorder;
            _previewMenuAccentBar.Background = pal.MenuSectionAccentBar;
            _previewMenuHdrTitle.Text = (_selectedRow != null ? _selectedRow.AreaGroup.ToUpperInvariant() : "SECTION") + " · MENU OPTIONS";
            _previewMenuHdrTitle.Foreground = pal.MenuSectionTitleForeground;
            _previewMenuBodyBox.Background = pal.MenuSectionBackground;
            _previewMenuBodyBox.BorderBrush = pal.MenuSectionBorder;
            _previewMenuItemText.Foreground = pal.AccentForeground;
        }
    }
}
