using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public sealed class TableColumnVisibilityConfig
    {
        public string TableKey { get; set; }
        public List<string> HiddenColumns { get; set; }

        public TableColumnVisibilityConfig()
        {
            TableKey = "";
            HiddenColumns = new List<string>();
        }

        public TableColumnVisibilityConfig Clone()
        {
            List<string> cols = new List<string>();
            if (HiddenColumns != null)
            {
                for (int i = 0; i < HiddenColumns.Count; i++)
                {
                    if (!string.IsNullOrEmpty(HiddenColumns[i]))
                    {
                        cols.Add(HiddenColumns[i]);
                    }
                }
            }
            return new TableColumnVisibilityConfig
            {
                TableKey = TableKey ?? "",
                HiddenColumns = cols
            };
        }
    }

    public sealed class LeftSidebarSectionStyleConfig
    {
        public int SectionIndex { get; set; }

        // Font, Color & Selected-Item Standout
        public double FontSize { get; set; }
        public double ActiveFontBoostPx { get; set; }
        public bool BoldWhenSelected { get; set; }
        public double ActiveBarWidthPx { get; set; }
        public bool ShowActiveBottomUnderline { get; set; }
        public bool UseCustomColors { get; set; }
        public string CustomSelectedTextHex { get; set; }
        public string CustomInactiveTextHex { get; set; }
        public string CustomAccentBarHex { get; set; }

        // Glow (Strictly OFF right now by default)
        public bool EnableGlow { get; set; }
        public bool GlowSelectedOnly { get; set; }
        public string GlowColorHex { get; set; }
        public double GlowRadiusPx { get; set; }
        public double GlowOpacityPct { get; set; }

        // Button Box / Outline Border (Strictly OFF right now by default)
        public bool EnableBox { get; set; }
        public bool BoxSelectedOnly { get; set; }
        public string BoxColorHex { get; set; }
        public double BoxThicknessPx { get; set; }
        public double BoxCornerRadiusPx { get; set; }

        // Section & Button Shading (Strictly OFF right now by default)
        public bool EnableSectionShading { get; set; }
        public string SectionShadingHex { get; set; }
        public double SectionShadingOpacityPct { get; set; }
        public bool EnableButtonShading { get; set; }
        public bool ButtonShadingSelectedOnly { get; set; }
        public string ButtonShadingHex { get; set; }
        public double ButtonShadingOpacityPct { get; set; }

        // Button Layout, Alignment & Spacing
        public string TextAlignmentMode { get; set; }     // "left", "center", "right", "distribute_h"
        public string VerticalAlignmentMode { get; set; } // "top", "middle", "bottom", "distribute_v"
        public double ButtonSpacingPx { get; set; }
        public double ButtonMinHeightPx { get; set; }
        public double ButtonPadX { get; set; }

        public LeftSidebarSectionStyleConfig()
        {
            ResetToDefault(0);
        }

        public static LeftSidebarSectionStyleConfig CreateDefault(int sectionIndex)
        {
            LeftSidebarSectionStyleConfig cfg = new LeftSidebarSectionStyleConfig();
            cfg.ResetToDefault(sectionIndex);
            return cfg;
        }

        public void ResetToDefault(int sectionIndex)
        {
            SectionIndex = Math.Max(0, Math.Min(2, sectionIndex));
            FontSize = 13.5;
            ActiveFontBoostPx = 1.0;
            BoldWhenSelected = true;
            ActiveBarWidthPx = 4.0;
            ShowActiveBottomUnderline = true;
            UseCustomColors = false;
            CustomSelectedTextHex = "#22D3EE";
            CustomInactiveTextHex = "#94A3B8";
            CustomAccentBarHex = "#22D3EE";

            // Strictly OFF by default right now
            EnableGlow = false;
            GlowSelectedOnly = true;
            GlowColorHex = "#22D3EE";
            GlowRadiusPx = 11.0;
            GlowOpacityPct = 75.0;

            // Strictly OFF by default right now
            EnableBox = false;
            BoxSelectedOnly = true;
            BoxColorHex = "#38BDF8";
            BoxThicknessPx = 1.5;
            BoxCornerRadiusPx = 5.0;

            // Strictly OFF by default right now
            EnableSectionShading = false;
            SectionShadingHex = "#0F243C";
            SectionShadingOpacityPct = 32.0;
            EnableButtonShading = false;
            ButtonShadingSelectedOnly = true;
            ButtonShadingHex = "#163858";
            ButtonShadingOpacityPct = 38.0;

            TextAlignmentMode = "left";
            VerticalAlignmentMode = SectionIndex == 0 ? "top" : (SectionIndex == 2 ? "bottom" : "middle");
            ButtonSpacingPx = 4.0;
            ButtonMinHeightPx = 32.0;
            ButtonPadX = 9.0;
        }

        public void CopyStyleFrom(LeftSidebarSectionStyleConfig src)
        {
            if (src == null) return;
            FontSize = src.FontSize;
            ActiveFontBoostPx = src.ActiveFontBoostPx;
            BoldWhenSelected = src.BoldWhenSelected;
            ActiveBarWidthPx = src.ActiveBarWidthPx;
            ShowActiveBottomUnderline = src.ShowActiveBottomUnderline;
            UseCustomColors = src.UseCustomColors;
            CustomSelectedTextHex = src.CustomSelectedTextHex;
            CustomInactiveTextHex = src.CustomInactiveTextHex;
            CustomAccentBarHex = src.CustomAccentBarHex;

            EnableGlow = src.EnableGlow;
            GlowSelectedOnly = src.GlowSelectedOnly;
            GlowColorHex = src.GlowColorHex;
            GlowRadiusPx = src.GlowRadiusPx;
            GlowOpacityPct = src.GlowOpacityPct;

            EnableBox = src.EnableBox;
            BoxSelectedOnly = src.BoxSelectedOnly;
            BoxColorHex = src.BoxColorHex;
            BoxThicknessPx = src.BoxThicknessPx;
            BoxCornerRadiusPx = src.BoxCornerRadiusPx;

            EnableSectionShading = src.EnableSectionShading;
            SectionShadingHex = src.SectionShadingHex;
            SectionShadingOpacityPct = src.SectionShadingOpacityPct;
            EnableButtonShading = src.EnableButtonShading;
            ButtonShadingSelectedOnly = src.ButtonShadingSelectedOnly;
            ButtonShadingHex = src.ButtonShadingHex;
            ButtonShadingOpacityPct = src.ButtonShadingOpacityPct;

            TextAlignmentMode = src.TextAlignmentMode;
            VerticalAlignmentMode = src.VerticalAlignmentMode;
            ButtonSpacingPx = src.ButtonSpacingPx;
            ButtonMinHeightPx = src.ButtonMinHeightPx;
            ButtonPadX = src.ButtonPadX;
            ClampValid();
        }

        public LeftSidebarSectionStyleConfig Clone()
        {
            LeftSidebarSectionStyleConfig copy = new LeftSidebarSectionStyleConfig();
            copy.SectionIndex = SectionIndex;
            copy.CopyStyleFrom(this);
            return copy;
        }

        private static double ClampDouble(double val, double lo, double hi, double fallback, int decimals)
        {
            double maxSafe = Math.Max(lo, hi);
            if (double.IsNaN(val) || double.IsInfinity(val)) return fallback;
            if (val < lo) return lo;
            if (val > maxSafe) return maxSafe;
            return Math.Round(val, decimals);
        }

        public void ClampValid()
        {
            if (SectionIndex < 0) SectionIndex = 0;
            if (SectionIndex > 2) SectionIndex = 2;

            if (FontSize <= 0.0) FontSize = 13.5;
            FontSize = ClampDouble(FontSize, 10.0, 22.0, 13.5, 1);
            ActiveFontBoostPx = ClampDouble(ActiveFontBoostPx, 0.0, 4.0, 1.0, 1);
            if (ActiveBarWidthPx <= 0.0) ActiveBarWidthPx = 4.0;
            ActiveBarWidthPx = ClampDouble(ActiveBarWidthPx, 2.0, 7.0, 4.0, 1);

            CustomSelectedTextHex = SurfaceColorCatalog.NormalizeHexColor(CustomSelectedTextHex, "#22D3EE");
            CustomInactiveTextHex = SurfaceColorCatalog.NormalizeHexColor(CustomInactiveTextHex, "#94A3B8");
            CustomAccentBarHex = SurfaceColorCatalog.NormalizeHexColor(CustomAccentBarHex, "#22D3EE");

            GlowColorHex = SurfaceColorCatalog.NormalizeHexColor(GlowColorHex, "#22D3EE");
            if (GlowRadiusPx <= 0.0) GlowRadiusPx = 11.0;
            GlowRadiusPx = ClampDouble(GlowRadiusPx, 2.0, 24.0, 11.0, 1);
            if (GlowOpacityPct <= 0.0) GlowOpacityPct = 75.0;
            GlowOpacityPct = ClampDouble(GlowOpacityPct, 15.0, 100.0, 75.0, 0);

            BoxColorHex = SurfaceColorCatalog.NormalizeHexColor(BoxColorHex, "#38BDF8");
            if (BoxThicknessPx <= 0.0) BoxThicknessPx = 1.5;
            BoxThicknessPx = ClampDouble(BoxThicknessPx, 1.0, 3.5, 1.5, 1);
            BoxCornerRadiusPx = ClampDouble(BoxCornerRadiusPx, 0.0, 12.0, 5.0, 1);

            SectionShadingHex = SurfaceColorCatalog.NormalizeHexColor(SectionShadingHex, "#0F243C");
            if (SectionShadingOpacityPct <= 0.0) SectionShadingOpacityPct = 32.0;
            SectionShadingOpacityPct = ClampDouble(SectionShadingOpacityPct, 5.0, 85.0, 32.0, 0);

            ButtonShadingHex = SurfaceColorCatalog.NormalizeHexColor(ButtonShadingHex, "#163858");
            if (ButtonShadingOpacityPct <= 0.0) ButtonShadingOpacityPct = 38.0;
            ButtonShadingOpacityPct = ClampDouble(ButtonShadingOpacityPct, 5.0, 90.0, 38.0, 0);

            string align = (TextAlignmentMode ?? "").Trim().ToLowerInvariant();
            if (align != "left" && align != "center" && align != "right" && align != "distribute_h")
            {
                TextAlignmentMode = "left";
            }
            else
            {
                TextAlignmentMode = align;
            }

            string vAlign = (VerticalAlignmentMode ?? "").Trim().ToLowerInvariant();
            if (vAlign != "top" && vAlign != "middle" && vAlign != "bottom" && vAlign != "distribute_v")
            {
                VerticalAlignmentMode = SectionIndex == 0 ? "top" : (SectionIndex == 2 ? "bottom" : "middle");
            }
            else
            {
                VerticalAlignmentMode = vAlign;
            }

            ButtonSpacingPx = ClampDouble(ButtonSpacingPx, 0.0, 18.0, 4.0, 1);
            if (ButtonMinHeightPx <= 0.0) ButtonMinHeightPx = 32.0;
            ButtonMinHeightPx = ClampDouble(ButtonMinHeightPx, 26.0, 46.0, 32.0, 0);
            if (ButtonPadX <= 0.0) ButtonPadX = 9.0;
            ButtonPadX = ClampDouble(ButtonPadX, 1.0, 20.0, 9.0, 1);
        }
    }

    public sealed class DashboardPanelSlotConfig
    {
        public string PanelId { get; set; }
        public bool IsVisible { get; set; }
        public double X { get; set; }
        public double Y { get; set; }
        public double Width { get; set; }
        public double Height { get; set; }
        public double NormX { get; set; }
        public double NormY { get; set; }
        public double NormW { get; set; }
        public double NormH { get; set; }

        public DashboardPanelSlotConfig()
        {
            PanelId = "";
            IsVisible = true;
            X = 0;
            Y = 0;
            Width = 420;
            Height = 240;
            NormX = 0;
            NormY = 0;
            NormW = 0;
            NormH = 0;
        }

        public DashboardPanelSlotConfig Clone()
        {
            return new DashboardPanelSlotConfig
            {
                PanelId = PanelId ?? "",
                IsVisible = IsVisible,
                X = X,
                Y = Y,
                Width = Width,
                Height = Height,
                NormX = NormX,
                NormY = NormY,
                NormW = NormW,
                NormH = NormH
            };
        }
    }

    public sealed class DateFormatPreset
    {
        public string Pattern { get; set; }
        public string CodeLabel { get; set; }
        public string Description { get; set; }

        public DateFormatPreset() { }

        public DateFormatPreset(string pattern, string codeLabel, string description)
        {
            Pattern = pattern;
            CodeLabel = codeLabel;
            Description = description;
        }

        public string FormatPreview(DateTime sampleDt)
        {
            return string.Format("{0}  ({1})", CodeLabel, sampleDt.ToString(Pattern, CultureInfo.InvariantCulture));
        }

        public override string ToString()
        {
            return string.Format("{0}  —  {1} ({2})",
                CodeLabel,
                DateTime.UtcNow.ToString(Pattern, CultureInfo.InvariantCulture),
                Description);
        }
    }

    /// <summary>
    /// Per-user UI, Font, Timezone (Zulu/UTC default vs Local), and Date-Format preferences.
    /// Stored atomically in %LOCALAPPDATA%\WinSecurePC\user-settings.json so every preference
    /// set by the current Windows user survives application restarts and OS reboots without
    /// requiring Administrator elevation.
    /// </summary>
    public sealed class UserDisplaySettings
    {
        // Default Page Tab font size is 16.0 px at true 1:1 physical scale (top banner stays fixed).
        public const double DefaultPageTabFontSize = 16.0;
        public const double MinPageTabFontSize = 10.0;
        public const double MaxPageTabFontSize = 20.0;
        public const double PageTabFontStep = 1.0;

        // Whole-app workspace font size (default 13.0 px >= 11 px at true 1:1 physical scale, persisted per user).
        public const double DefaultAppFontSize = 13.0;
        public const double MinAppFontSize = 10.0;
        public const double MaxAppFontSize = 18.0;
        public const double AppFontStep = 1.0;

        // Per-map card title font sizes (true 1:1 physical scale, >= 11 px readable without zooming in, persisted independently per map).
        public const double DefaultMapCardFontSize = 14.0;
        public const double MinMapCardFontSize = 10.0;
        public const double MaxMapCardFontSize = 22.0;
        public const double MapCardFontStep = 1.0;

        public const int CurrentFontSchemaVersion = 3;
        public const int CurrentSurfaceThemeSchemaVersion = 2;
        public const int CurrentDashboardSchemaVersion = 2;

        // Per-user default color brightness percentages (safe dim floor 45% so colors never disappear; max 150% vivid boost).
        public const double DefaultBrightnessPct = 85.0;
        public const double DefaultDashboardBrightnessPct = 85.0;
        public const double DefaultTopBannerBrightnessPct = 95.0;
        public const double DefaultMinimizedBannerBrightnessPct = 130.0;
        public const double DefaultGreenBrightnessPct = 70.0;
        public const double DefaultRedBrightnessPct = 85.0;
        public const double DefaultAmberBrightnessPct = 95.0;
        public const double DefaultCyanBrightnessPct = 100.0;
        public const double DefaultNeutralBrightnessPct = 125.0;
        public const double MinBrightnessPct = 45.0;
        public const double MaxBrightnessPct = 150.0;
        public const double BrightnessStepPct = 5.0;

        public const string DefaultDateFormatPattern = "yyyy-MM-dd";

        private static readonly object SyncLock = new object();
        private static string _customSettingsPathOverride;
        private static string _testRunnerDefaultPathOverride;
        private static UserDisplaySettings _current;

        public static event Action SettingsChanged;
        public static event Action SurfaceColorsChanged;

        private static readonly DateFormatPreset[] Presets = new DateFormatPreset[]
        {
            new DateFormatPreset("yyyy-MM-dd", "YYYY-MM-DD", "ISO 8601 / Military / Forensic"),
            new DateFormatPreset("yyyy/MM/dd", "YYYY/MM/DD", "Year / Month / Day"),
            new DateFormatPreset("MM/dd/yyyy", "MM/DD/YYYY", "US Padded"),
            new DateFormatPreset("M/d/yyyy", "M/D/YYYY", "US Compact"),
            new DateFormatPreset("dd/MM/yyyy", "DD/MM/YYYY", "International"),
            new DateFormatPreset("dd MMM yyyy", "DD MMM YYYY", "DoD / Aviation"),
            new DateFormatPreset("MMM dd, yyyy", "MMM DD, YYYY", "Editorial")
        };

        public double PageTabFontSize { get; set; }
        public double AppFontSize { get; set; }
        public int FontSchemaVersion { get; set; }
        public bool UseLocalTimezone { get; set; }
        public string DateFormatPattern { get; set; }
        public double SavedWindowWidth { get; set; }
        public double SavedWindowHeight { get; set; }
        public string ScreenshotSaveDirectory { get; set; }

        // Master, Zone (Top Row & Minimized Banner), and Individual Color Channel Brightness (%)
        public double DashboardBrightnessPct { get; set; }
        public double TopBannerBrightnessPct { get; set; }
        public double MinimizedBannerBrightnessPct { get; set; }
        public double GreenBrightnessPct { get; set; }
        public double RedBrightnessPct { get; set; }
        public double AmberBrightnessPct { get; set; }
        public double CyanBrightnessPct { get; set; }
        public double NeutralBrightnessPct { get; set; }

        // WARMACHINE Bottom Telemetry Banner & Global Display Mode (Dark / Light) Preferences
        public bool IsLightMode { get; set; }
        public bool LlmBottomBarPinned { get; set; }
        public bool UseFahrenheitTemp { get; set; }
        public int CustomPsuWatts { get; set; }         // 0 = Auto-Sized Hardware TDP
        public string PowerHistoryRange { get; set; }   // "30m", "1h", "4h", "12h", "1d", "1w", "1m"

        // v6.0.0 ENTERPRISE Live Matrix AI Avatar Dock Preferences (Strictly OFF by default)
        public bool EnableAiAvatar { get; set; }
        public string AiAvatarPreset { get; set; }      // "face", "female", "male"

        // v6.2.0 Per-Map Independent Card Font Sizes (persisted across reboots; restored per-page via Reset Default)
        public double TrafficMapCardFontSize { get; set; }
        public double AccessMapCardFontSize { get; set; }
        public double DiscoveryMapCardFontSize { get; set; }

        // v6.2.0 Customizable Timeframe Dashboard Preferences & Magnetic-Snap Panel Layout
        public string DashboardTimeframePreset { get; set; }
        public int DashboardSchemaVersion { get; set; } // "24h", "48h", "72h", "7d", "30d", "custom"
        public string DashboardCustomFromDateIso { get; set; }
        public string DashboardCustomToDateIso { get; set; }
        public List<DashboardPanelSlotConfig> DashboardPanels { get; set; }

        // v6.2.1 Per-Table Persisted Column Visibility ("Edit Columns" hide/show across all tables)
        public List<TableColumnVisibilityConfig> HiddenTableColumns { get; set; }

        // v6.6.2 / v6.6.4 / v6.6.11 Independent 3-Section Sidebar Customization, Divider Line Geometry & Left/Right Dock Toggle
        public const int CurrentSidebarLayoutSchemaVersion = 2;
        public const string DefaultSidebarDividerColorHex = "#2E4A6E";
        public const double DefaultSidebarDividerLengthPct = 94.0;
        public const double DefaultSidebarDividerWidthPx = 168.0;
        public const double DefaultSidebarDividerHeightPx = 1.5;

        public int SidebarLayoutSchemaVersion { get; set; }
        public string SidebarDockSide { get; set; } // "left" (default) or "right"
        public List<LeftSidebarSectionStyleConfig> LeftSidebarSections { get; set; }
        public string SidebarDividerColorHex { get; set; }
        public double SidebarDividerLengthPct { get; set; }
        public double SidebarDividerWidthPx { get; set; }
        public double SidebarDividerHeightPx { get; set; }

        // v6.6.10 3D World Globe Layer Toggles (Galaxy OFF, Lon/Lat OFF, Capitals ON, Cities ON, Countries Borders ON by default)
        public const int CurrentGlobeLayersSchemaVersion = 2;
        public int GlobeLayersSchemaVersion { get; set; }
        public bool ShowGlobeGalaxy { get; set; }
        public bool ShowGlobeLonLat { get; set; }
        public bool ShowGlobeCapitals { get; set; }
        public bool ShowGlobeCities { get; set; }
        public bool ShowGlobeCountries { get; set; }

        [ScriptIgnore]
        public bool IsSidebarDockedRight
        {
            get { return string.Equals(SidebarDockSide, "right", StringComparison.OrdinalIgnoreCase); }
        }

        // v5.2.0 Unified Page, Sub-Page, Sub-Sub-Page, Tab Banner & Menu Section Color Wheel / Shading / Opacity / Brightness Settings
        public int SurfaceThemeSchemaVersion { get; set; }
        public bool SyncMenuColorsWithPages { get; set; }
        public bool SyncTabBannersTogether { get; set; }
        public List<SurfaceColorConfig> SurfaceColors { get; set; }

        [ScriptIgnore]
        private Dictionary<string, SurfaceColorConfig> _surfaceIndex;

        public UserDisplaySettings()
        {
            PageTabFontSize = DefaultPageTabFontSize;
            AppFontSize = DefaultAppFontSize;
            FontSchemaVersion = CurrentFontSchemaVersion;
            UseLocalTimezone = false; // Zulu (UTC) by default
            DateFormatPattern = DefaultDateFormatPattern;
            SavedWindowWidth = 0;
            SavedWindowHeight = 0;
            ScreenshotSaveDirectory = "";
            IsLightMode = false;
            LlmBottomBarPinned = true;
            UseFahrenheitTemp = false;
            CustomPsuWatts = 0;
            PowerHistoryRange = "1h";
            EnableAiAvatar = false;
            AiAvatarPreset = "face";
            TrafficMapCardFontSize = DefaultMapCardFontSize;
            AccessMapCardFontSize = DefaultMapCardFontSize;
            DiscoveryMapCardFontSize = DefaultMapCardFontSize;
            DashboardSchemaVersion = CurrentDashboardSchemaVersion;
            DashboardTimeframePreset = "live";
            DashboardCustomFromDateIso = "";
            DashboardCustomToDateIso = "";
            DashboardPanels = new List<DashboardPanelSlotConfig>();
            HiddenTableColumns = new List<TableColumnVisibilityConfig>();
            SidebarLayoutSchemaVersion = CurrentSidebarLayoutSchemaVersion;
            SidebarDockSide = "left";
            LeftSidebarSections = BuildDefaultLeftSidebarSections();
            ResetSidebarDividerDefaults();
            GlobeLayersSchemaVersion = CurrentGlobeLayersSchemaVersion;
            ShowGlobeGalaxy = false;
            ShowGlobeLonLat = false;
            ShowGlobeCapitals = true;
            ShowGlobeCities = true;
            ShowGlobeCountries = true;
            SurfaceThemeSchemaVersion = CurrentSurfaceThemeSchemaVersion;
            SyncMenuColorsWithPages = true;
            SyncTabBannersTogether = true;
            SurfaceColors = SurfaceColorCatalog.BuildDefaultList();
            RebuildSurfaceIndex();
            ResetBrightnessDefaults();
        }

        public void ResetBrightnessDefaults()
        {
            DashboardBrightnessPct = DefaultDashboardBrightnessPct;
            TopBannerBrightnessPct = DefaultTopBannerBrightnessPct;
            MinimizedBannerBrightnessPct = DefaultMinimizedBannerBrightnessPct;
            GreenBrightnessPct = DefaultGreenBrightnessPct;
            RedBrightnessPct = DefaultRedBrightnessPct;
            AmberBrightnessPct = DefaultAmberBrightnessPct;
            CyanBrightnessPct = DefaultCyanBrightnessPct;
            NeutralBrightnessPct = DefaultNeutralBrightnessPct;
        }

        private static double ClampBrightnessField(double pct, double defaultVal)
        {
            double lo = MinBrightnessPct;
            double hi = Math.Max(lo, MaxBrightnessPct);
            if (double.IsNaN(pct) || double.IsInfinity(pct) || pct <= 0.0)
            {
                return defaultVal;
            }
            if (pct < lo) return lo;
            if (pct > hi) return hi;
            return Math.Round(pct, 0);
        }

        public static IList<DateFormatPreset> GetDateFormatPresets()
        {
            return Array.AsReadOnly(Presets);
        }

        public static string GetUserSettingsFilePath()
        {
            lock (SyncLock)
            {
                if (!string.IsNullOrEmpty(_customSettingsPathOverride))
                {
                    return _customSettingsPathOverride;
                }
                if (!string.IsNullOrEmpty(_testRunnerDefaultPathOverride))
                {
                    return _testRunnerDefaultPathOverride;
                }
            }
            string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrEmpty(localApp))
            {
                localApp = Path.GetTempPath();
            }
            return Path.Combine(localApp, "WinSecurePC", "user-settings.json");
        }

        public static void SetTestRunnerDefaultSettingsPath(string defaultPath)
        {
            lock (SyncLock)
            {
                _testRunnerDefaultPathOverride = defaultPath;
                _current = LoadFromDiskInternal(GetUserSettingsFilePath());
            }
            RaiseSettingsChanged();
        }

        public static void SetCustomSettingsPathForTests(string customPath)
        {
            lock (SyncLock)
            {
                _customSettingsPathOverride = customPath;
                _current = LoadFromDiskInternal(GetUserSettingsFilePath());
            }
            RaiseSettingsChanged();
        }

        public static UserDisplaySettings Current
        {
            get
            {
                lock (SyncLock)
                {
                    if (_current == null)
                    {
                        _current = LoadFromDiskInternal(GetUserSettingsFilePath());
                    }
                    return _current;
                }
            }
        }

        private static double ClampMapCardFontField(double val)
        {
            double lo = MinMapCardFontSize;
            double hi = Math.Max(lo, MaxMapCardFontSize);
            if (double.IsNaN(val) || double.IsInfinity(val) || val <= 0.0)
            {
                return DefaultMapCardFontSize;
            }
            if (val < lo) return lo;
            if (val > hi) return hi;
            return Math.Round(val, 1);
        }

        public void ClampValid()
        {
            double hi = Math.Max(MinPageTabFontSize, MaxPageTabFontSize);
            if (double.IsNaN(PageTabFontSize) || double.IsInfinity(PageTabFontSize) || PageTabFontSize <= 0)
            {
                PageTabFontSize = DefaultPageTabFontSize;
            }
            if (PageTabFontSize < MinPageTabFontSize) PageTabFontSize = MinPageTabFontSize;
            if (PageTabFontSize > hi) PageTabFontSize = hi;
            PageTabFontSize = Math.Round(PageTabFontSize, 1);

            double appHi = Math.Max(MinAppFontSize, MaxAppFontSize);
            if (double.IsNaN(AppFontSize) || double.IsInfinity(AppFontSize) || AppFontSize <= 0)
            {
                AppFontSize = DefaultAppFontSize;
            }
            if (AppFontSize < MinAppFontSize) AppFontSize = MinAppFontSize;
            if (AppFontSize > appHi) AppFontSize = appHi;
            AppFontSize = Math.Round(AppFontSize, 1);

            if (FontSchemaVersion < CurrentFontSchemaVersion)
            {
                FontSchemaVersion = CurrentFontSchemaVersion;
            }

            bool validFmt = false;
            if (!string.IsNullOrEmpty(DateFormatPattern))
            {
                for (int i = 0; i < Presets.Length; i++)
                {
                    if (string.Equals(Presets[i].Pattern, DateFormatPattern, StringComparison.Ordinal))
                    {
                        validFmt = true;
                        break;
                    }
                }
            }
            if (!validFmt)
            {
                DateFormatPattern = DefaultDateFormatPattern;
            }

            if (double.IsNaN(SavedWindowWidth) || double.IsInfinity(SavedWindowWidth) || SavedWindowWidth < 0)
                SavedWindowWidth = 0;
            if (double.IsNaN(SavedWindowHeight) || double.IsInfinity(SavedWindowHeight) || SavedWindowHeight < 0)
                SavedWindowHeight = 0;
            ScreenshotSaveDirectory = InputSecurityGuard.SanitizeBoundedText((ScreenshotSaveDirectory ?? "").Trim(), 512, false);

            DashboardBrightnessPct = ClampBrightnessField(DashboardBrightnessPct, DefaultDashboardBrightnessPct);
            TopBannerBrightnessPct = ClampBrightnessField(TopBannerBrightnessPct, DefaultTopBannerBrightnessPct);
            MinimizedBannerBrightnessPct = ClampBrightnessField(MinimizedBannerBrightnessPct, DefaultMinimizedBannerBrightnessPct);
            GreenBrightnessPct = ClampBrightnessField(GreenBrightnessPct, DefaultGreenBrightnessPct);
            RedBrightnessPct = ClampBrightnessField(RedBrightnessPct, DefaultRedBrightnessPct);
            AmberBrightnessPct = ClampBrightnessField(AmberBrightnessPct, DefaultAmberBrightnessPct);
            CyanBrightnessPct = ClampBrightnessField(CyanBrightnessPct, DefaultCyanBrightnessPct);
            NeutralBrightnessPct = ClampBrightnessField(NeutralBrightnessPct, DefaultNeutralBrightnessPct);

            if (CustomPsuWatts != 0)
            {
                if (CustomPsuWatts < 100) CustomPsuWatts = 100;
                if (CustomPsuWatts > 50000) CustomPsuWatts = 50000;
            }
            string pr = (PowerHistoryRange ?? "").Trim().ToLowerInvariant();
            if (pr != "30m" && pr != "1h" && pr != "4h" && pr != "12h" && pr != "1d" && pr != "1w" && pr != "1m")
            {
                PowerHistoryRange = "1h";
            }
            else
            {
                PowerHistoryRange = pr;
            }

            string av = (AiAvatarPreset ?? "").Trim().ToLowerInvariant();
            if (av != "face" && av != "female" && av != "male")
            {
                AiAvatarPreset = "face";
            }
            else
            {
                AiAvatarPreset = av;
            }

            TrafficMapCardFontSize = ClampMapCardFontField(TrafficMapCardFontSize);
            AccessMapCardFontSize = ClampMapCardFontField(AccessMapCardFontSize);
            DiscoveryMapCardFontSize = ClampMapCardFontField(DiscoveryMapCardFontSize);

            string dtf = (DashboardTimeframePreset ?? "").Trim().ToLowerInvariant();
            if (dtf != "live" && dtf != "24h" && dtf != "48h" && dtf != "72h" && dtf != "7d" && dtf != "30d" && dtf != "custom")
            {
                DashboardTimeframePreset = "live";
            }
            else
            {
                DashboardTimeframePreset = dtf;
            }
            if (DashboardSchemaVersion <= 0) DashboardSchemaVersion = CurrentDashboardSchemaVersion;
            if (GlobeLayersSchemaVersion < CurrentGlobeLayersSchemaVersion)
            {
                GlobeLayersSchemaVersion = CurrentGlobeLayersSchemaVersion;
                ShowGlobeGalaxy = false;
                ShowGlobeLonLat = false;
                ShowGlobeCapitals = true;
                ShowGlobeCities = true;
                ShowGlobeCountries = true;
            }
            DashboardCustomFromDateIso = InputSecurityGuard.SanitizeBoundedText((DashboardCustomFromDateIso ?? "").Trim(), 32, false);
            DashboardCustomToDateIso = InputSecurityGuard.SanitizeBoundedText((DashboardCustomToDateIso ?? "").Trim(), 32, false);

            if (DashboardPanels == null)
            {
                DashboardPanels = new List<DashboardPanelSlotConfig>();
            }
            else
            {
                List<DashboardPanelSlotConfig> cleanPanels = new List<DashboardPanelSlotConfig>(DashboardPanels.Count);
                HashSet<string> seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < DashboardPanels.Count && cleanPanels.Count < 24; i++)
                {
                    DashboardPanelSlotConfig p = DashboardPanels[i];
                    if (p == null || string.IsNullOrWhiteSpace(p.PanelId)) continue;
                    string pid = InputSecurityGuard.SanitizeBoundedText(p.PanelId.Trim(), 48, false);
                    if (!IsValidDashboardPanelIdentifier(pid) || !seenIds.Add(pid)) continue;
                    double px = (double.IsNaN(p.X) || double.IsInfinity(p.X)) ? 0.0 : Math.Max(0.0, Math.Min(4000.0, Math.Round(p.X)));
                    double py = (double.IsNaN(p.Y) || double.IsInfinity(p.Y)) ? 0.0 : Math.Max(0.0, Math.Min(4000.0, Math.Round(p.Y)));
                    double pw = (double.IsNaN(p.Width) || double.IsInfinity(p.Width)) ? 420.0 : Math.Max(200.0, Math.Min(3600.0, Math.Round(p.Width)));
                    double ph = (double.IsNaN(p.Height) || double.IsInfinity(p.Height)) ? 220.0 : Math.Max(90.0, Math.Min(2400.0, Math.Round(p.Height)));
                    double nx = (double.IsNaN(p.NormX) || double.IsInfinity(p.NormX)) ? 0.0 : Math.Max(0.0, Math.Min(1.0, p.NormX));
                    double ny = (double.IsNaN(p.NormY) || double.IsInfinity(p.NormY)) ? 0.0 : Math.Max(0.0, Math.Min(1.0, p.NormY));
                    double nw = (double.IsNaN(p.NormW) || double.IsInfinity(p.NormW)) ? 0.0 : Math.Max(0.0, Math.Min(1.0, p.NormW));
                    double nh = (double.IsNaN(p.NormH) || double.IsInfinity(p.NormH)) ? 0.0 : Math.Max(0.0, Math.Min(1.0, p.NormH));
                    cleanPanels.Add(new DashboardPanelSlotConfig
                    {
                        PanelId = pid,
                        IsVisible = p.IsVisible,
                        X = px,
                        Y = py,
                        Width = pw,
                        Height = ph,
                        NormX = nx,
                        NormY = ny,
                        NormW = nw,
                        NormH = nh
                    });
                }
                DashboardPanels = cleanPanels;
            }

            if (HiddenTableColumns == null)
            {
                HiddenTableColumns = new List<TableColumnVisibilityConfig>();
            }
            else
            {
                List<TableColumnVisibilityConfig> cleanTables = new List<TableColumnVisibilityConfig>(HiddenTableColumns.Count);
                HashSet<string> seenTableKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < HiddenTableColumns.Count && cleanTables.Count < 64; i++)
                {
                    TableColumnVisibilityConfig tc = HiddenTableColumns[i];
                    if (tc == null || string.IsNullOrWhiteSpace(tc.TableKey)) continue;
                    string tKey = InputSecurityGuard.SanitizeBoundedText(tc.TableKey.Trim(), 64, false);
                    if (!IsValidTableIdentifier(tKey) || !seenTableKeys.Add(tKey)) continue;

                    List<string> cleanCols = new List<string>();
                    if (tc.HiddenColumns != null)
                    {
                        HashSet<string> seenCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        for (int c = 0; c < tc.HiddenColumns.Count && cleanCols.Count < 48; c++)
                        {
                            if (string.IsNullOrWhiteSpace(tc.HiddenColumns[c])) continue;
                            string colToken = InputSecurityGuard.SanitizeBoundedText(tc.HiddenColumns[c].Trim(), 80, false);
                            if (string.IsNullOrEmpty(colToken) || !seenCols.Add(colToken)) continue;
                            cleanCols.Add(colToken);
                        }
                    }
                    if (cleanCols.Count > 0)
                    {
                        cleanTables.Add(new TableColumnVisibilityConfig
                        {
                            TableKey = tKey,
                            HiddenColumns = cleanCols
                        });
                    }
                }
                HiddenTableColumns = cleanTables;
            }

            string dockSide = (SidebarDockSide ?? "").Trim().ToLowerInvariant();
            SidebarDockSide = (dockSide == "right") ? "right" : "left";
            LeftSidebarSections = NormalizeLeftSidebarSections(LeftSidebarSections);

            if (SidebarLayoutSchemaVersion < CurrentSidebarLayoutSchemaVersion)
            {
                SidebarLayoutSchemaVersion = CurrentSidebarLayoutSchemaVersion;
                if (LeftSidebarSections != null && LeftSidebarSections.Count == 3 &&
                    string.Equals(LeftSidebarSections[0].VerticalAlignmentMode, "middle", StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(LeftSidebarSections[2].VerticalAlignmentMode, "middle", StringComparison.OrdinalIgnoreCase))
                {
                    LeftSidebarSections[0].VerticalAlignmentMode = "top";
                    LeftSidebarSections[2].VerticalAlignmentMode = "bottom";
                }
            }

            SidebarDividerColorHex = SurfaceColorCatalog.NormalizeHexColor(SidebarDividerColorHex, DefaultSidebarDividerColorHex);
            if (double.IsNaN(SidebarDividerLengthPct) || double.IsInfinity(SidebarDividerLengthPct) || SidebarDividerLengthPct <= 0.0)
            {
                SidebarDividerLengthPct = DefaultSidebarDividerLengthPct;
            }
            if (SidebarDividerLengthPct < 10.0) SidebarDividerLengthPct = 10.0;
            if (SidebarDividerLengthPct > 100.0) SidebarDividerLengthPct = 100.0;
            SidebarDividerLengthPct = Math.Round(SidebarDividerLengthPct, 0);

            if (double.IsNaN(SidebarDividerWidthPx) || double.IsInfinity(SidebarDividerWidthPx) || SidebarDividerWidthPx <= 0.0)
            {
                SidebarDividerWidthPx = DefaultSidebarDividerWidthPx;
            }
            if (SidebarDividerWidthPx < 20.0) SidebarDividerWidthPx = 20.0;
            if (SidebarDividerWidthPx > 265.0) SidebarDividerWidthPx = 265.0;
            SidebarDividerWidthPx = Math.Round(SidebarDividerWidthPx, 0);

            if (double.IsNaN(SidebarDividerHeightPx) || double.IsInfinity(SidebarDividerHeightPx) || SidebarDividerHeightPx <= 0.0)
            {
                SidebarDividerHeightPx = DefaultSidebarDividerHeightPx;
            }
            if (SidebarDividerHeightPx < 1.0) SidebarDividerHeightPx = 1.0;
            if (SidebarDividerHeightPx > 14.0) SidebarDividerHeightPx = 14.0;
            SidebarDividerHeightPx = Math.Round(SidebarDividerHeightPx, 1);

            bool upgradeV510Surfaces = (SurfaceThemeSchemaVersion < CurrentSurfaceThemeSchemaVersion);
            SurfaceColors = SurfaceColorCatalog.NormalizeAndMergeList(SurfaceColors, upgradeV510Surfaces);
            SurfaceThemeSchemaVersion = CurrentSurfaceThemeSchemaVersion;
            RebuildSurfaceIndex();
        }

        public void ResetSidebarDividerDefaults()
        {
            SidebarDividerColorHex = DefaultSidebarDividerColorHex;
            SidebarDividerLengthPct = DefaultSidebarDividerLengthPct;
            SidebarDividerWidthPx = DefaultSidebarDividerWidthPx;
            SidebarDividerHeightPx = DefaultSidebarDividerHeightPx;
        }

        public static List<LeftSidebarSectionStyleConfig> BuildDefaultLeftSidebarSections()
        {
            List<LeftSidebarSectionStyleConfig> list = new List<LeftSidebarSectionStyleConfig>(3);
            list.Add(LeftSidebarSectionStyleConfig.CreateDefault(0));
            list.Add(LeftSidebarSectionStyleConfig.CreateDefault(1));
            list.Add(LeftSidebarSectionStyleConfig.CreateDefault(2));
            return list;
        }

        private static List<LeftSidebarSectionStyleConfig> NormalizeLeftSidebarSections(List<LeftSidebarSectionStyleConfig> raw)
        {
            LeftSidebarSectionStyleConfig[] slots = new LeftSidebarSectionStyleConfig[3];
            if (raw != null)
            {
                for (int i = 0; i < raw.Count; i++)
                {
                    LeftSidebarSectionStyleConfig item = raw[i];
                    if (item == null) continue;
                    int idx = (item.SectionIndex >= 0 && item.SectionIndex <= 2 && slots[item.SectionIndex] == null)
                        ? item.SectionIndex
                        : (i >= 0 && i <= 2 && slots[i] == null ? i : -1);
                    if (idx < 0 || idx > 2) continue;
                    LeftSidebarSectionStyleConfig copy = item.Clone();
                    copy.SectionIndex = idx;
                    copy.ClampValid();
                    slots[idx] = copy;
                }
            }
            List<LeftSidebarSectionStyleConfig> clean = new List<LeftSidebarSectionStyleConfig>(3);
            for (int s = 0; s < 3; s++)
            {
                clean.Add(slots[s] != null ? slots[s] : LeftSidebarSectionStyleConfig.CreateDefault(s));
            }
            return clean;
        }

        public LeftSidebarSectionStyleConfig GetLeftSidebarSection(int sectionIndex)
        {
            int idx = Math.Max(0, Math.Min(2, sectionIndex));
            if (LeftSidebarSections == null || LeftSidebarSections.Count < 3)
            {
                LeftSidebarSections = NormalizeLeftSidebarSections(LeftSidebarSections);
            }
            return LeftSidebarSections[idx];
        }

        public void CloneLeftSidebarSectionToTargets(int sourceSectionIndex, bool applyToSec0, bool applyToSec1, bool applyToSec2)
        {
            if (LeftSidebarSections == null || LeftSidebarSections.Count < 3)
            {
                LeftSidebarSections = NormalizeLeftSidebarSections(LeftSidebarSections);
            }
            int srcIdx = Math.Max(0, Math.Min(2, sourceSectionIndex));
            LeftSidebarSectionStyleConfig src = LeftSidebarSections[srcIdx].Clone();
            if (applyToSec0 && srcIdx != 0) LeftSidebarSections[0].CopyStyleFrom(src);
            if (applyToSec1 && srcIdx != 1) LeftSidebarSections[1].CopyStyleFrom(src);
            if (applyToSec2 && srcIdx != 2) LeftSidebarSections[2].CopyStyleFrom(src);
        }

        public void ApplyLeftSidebarSectionToAll(int sourceSectionIndex)
        {
            CloneLeftSidebarSectionToTargets(sourceSectionIndex, true, true, true);
        }

        private static bool IsValidTableIdentifier(string s)
        {
            if (string.IsNullOrEmpty(s) || s.Length > 64) return false;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                bool ok = (c >= 'a' && c <= 'z') ||
                          (c >= 'A' && c <= 'Z') ||
                          (c >= '0' && c <= '9') ||
                          c == '_' || c == '-' || c == '.';
                if (!ok) return false;
            }
            return true;
        }

        public List<string> GetHiddenTableColumns(string tableKey)
        {
            List<string> res = new List<string>();
            if (string.IsNullOrWhiteSpace(tableKey) || HiddenTableColumns == null) return res;
            string key = tableKey.Trim();
            for (int i = 0; i < HiddenTableColumns.Count; i++)
            {
                TableColumnVisibilityConfig tc = HiddenTableColumns[i];
                if (tc != null && string.Equals(tc.TableKey, key, StringComparison.OrdinalIgnoreCase))
                {
                    if (tc.HiddenColumns != null)
                    {
                        for (int c = 0; c < tc.HiddenColumns.Count; c++)
                        {
                            if (!string.IsNullOrEmpty(tc.HiddenColumns[c])) res.Add(tc.HiddenColumns[c]);
                        }
                    }
                    break;
                }
            }
            return res;
        }

        public void SetHiddenTableColumns(string tableKey, IList<string> hiddenColumns)
        {
            if (string.IsNullOrWhiteSpace(tableKey)) return;
            string key = InputSecurityGuard.SanitizeBoundedText(tableKey.Trim(), 64, false);
            if (!IsValidTableIdentifier(key)) return;
            if (HiddenTableColumns == null) HiddenTableColumns = new List<TableColumnVisibilityConfig>();

            for (int i = HiddenTableColumns.Count - 1; i >= 0; i--)
            {
                if (HiddenTableColumns[i] == null ||
                    string.Equals(HiddenTableColumns[i].TableKey, key, StringComparison.OrdinalIgnoreCase))
                {
                    HiddenTableColumns.RemoveAt(i);
                }
            }

            if (hiddenColumns != null && hiddenColumns.Count > 0)
            {
                List<string> clean = new List<string>();
                HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < hiddenColumns.Count && clean.Count < 48; i++)
                {
                    if (string.IsNullOrWhiteSpace(hiddenColumns[i])) continue;
                    string tok = InputSecurityGuard.SanitizeBoundedText(hiddenColumns[i].Trim(), 80, false);
                    if (!string.IsNullOrEmpty(tok) && seen.Add(tok))
                    {
                        clean.Add(tok);
                    }
                }
                if (clean.Count > 0)
                {
                    HiddenTableColumns.Add(new TableColumnVisibilityConfig
                    {
                        TableKey = key,
                        HiddenColumns = clean
                    });
                }
            }
        }

        private static bool IsValidDashboardPanelIdentifier(string s)
        {
            if (string.IsNullOrEmpty(s) || s.Length > 48) return false;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                bool ok = (c >= 'a' && c <= 'z') ||
                          (c >= 'A' && c <= 'Z') ||
                          (c >= '0' && c <= '9') ||
                          c == '_' || c == '-';
                if (!ok) return false;
            }
            return true;
        }

        private void RebuildSurfaceIndex()
        {
            Dictionary<string, SurfaceColorConfig> idx = new Dictionary<string, SurfaceColorConfig>(StringComparer.OrdinalIgnoreCase);
            if (SurfaceColors != null)
            {
                for (int i = 0; i < SurfaceColors.Count; i++)
                {
                    SurfaceColorConfig c = SurfaceColors[i];
                    if (c != null && !string.IsNullOrEmpty(c.SurfaceKey))
                    {
                        idx[c.SurfaceKey] = c;
                    }
                }
            }
            _surfaceIndex = idx;
        }

        public SurfaceColorConfig GetSurfaceColor(string surfaceKey)
        {
            if (_surfaceIndex == null) RebuildSurfaceIndex();
            SurfaceColorConfig found;
            if (!string.IsNullOrEmpty(surfaceKey) && _surfaceIndex != null && _surfaceIndex.TryGetValue(surfaceKey.Trim(), out found) && found != null)
            {
                return found;
            }
            SurfaceColorDescriptor d = SurfaceColorCatalog.GetDescriptor(surfaceKey);
            return new SurfaceColorConfig
            {
                SurfaceKey = d.Key,
                HexColor = d.DefaultHex,
                ShadePct = d.DefaultShadePct,
                OpacityPct = d.DefaultOpacityPct,
                BrightnessPct = d.DefaultBrightnessPct
            };
        }

        public void SetSurfaceColor(string surfaceKey, string hexColor, double shadePct, double opacityPct)
        {
            SurfaceColorConfig cur = GetSurfaceColor(surfaceKey);
            SetSurfaceColor(surfaceKey, hexColor, shadePct, opacityPct, cur != null ? cur.BrightnessPct : SurfaceColorCatalog.DefaultSurfaceBrightnessPct);
        }

        public void SetSurfaceColor(string surfaceKey, string hexColor, double shadePct, double opacityPct, double brightnessPct)
        {
            if (!SurfaceColorCatalog.IsKnownSurfaceKey(surfaceKey)) return;
            SurfaceColorDescriptor d = SurfaceColorCatalog.GetDescriptor(surfaceKey);
            if (SurfaceColors == null) SurfaceColors = SurfaceColorCatalog.BuildDefaultList();

            string normHex = SurfaceColorCatalog.NormalizeHexColor(hexColor, d.DefaultHex);
            double normShade = SurfaceColorCatalog.ClampShadePct(shadePct, d.DefaultShadePct);
            double normOpac = SurfaceColorCatalog.ClampOpacityPct(opacityPct, d.DefaultOpacityPct);
            double normBright = SurfaceColorCatalog.ClampSurfaceBrightnessPct(brightnessPct, d.DefaultBrightnessPct);

            UpsertSingleSurfaceEntry(d.Key, normHex, normShade, normOpac, normBright);

            if (SyncTabBannersTogether &&
                string.Equals(d.Category, SurfaceColorCatalog.CategoryTabBanner, StringComparison.OrdinalIgnoreCase))
            {
                UpsertSingleSurfaceEntry("banner.main_tabs", normHex, normShade, normOpac, normBright);
                UpsertSingleSurfaceEntry("banner.sub_tabs", normHex, normShade, normOpac, normBright);
                UpsertSingleSurfaceEntry("banner.subsub_tabs", normHex, normShade, normOpac, normBright);
            }

            if (SyncMenuColorsWithPages &&
                string.Equals(d.Category, SurfaceColorCatalog.CategoryMainPage, StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrEmpty(d.LinkedMenuKey))
            {
                SurfaceColorDescriptor menuDesc = SurfaceColorCatalog.GetDescriptor(d.LinkedMenuKey);
                double menuOpac = SurfaceColorCatalog.ClampOpacityPct(Math.Min(SurfaceColorCatalog.MaxOpacityPct, normOpac + 4.0), menuDesc.DefaultOpacityPct);
                UpsertSingleSurfaceEntry(menuDesc.Key, normHex, normShade, menuOpac, normBright);
            }
            RebuildSurfaceIndex();
        }

        private void UpsertSingleSurfaceEntry(string canonicalKey, string hex, double shadePct, double opacityPct, double brightnessPct)
        {
            for (int i = 0; i < SurfaceColors.Count; i++)
            {
                if (SurfaceColors[i] != null && string.Equals(SurfaceColors[i].SurfaceKey, canonicalKey, StringComparison.OrdinalIgnoreCase))
                {
                    SurfaceColors[i].HexColor = hex;
                    SurfaceColors[i].ShadePct = shadePct;
                    SurfaceColors[i].OpacityPct = opacityPct;
                    SurfaceColors[i].BrightnessPct = brightnessPct;
                    return;
                }
            }
            SurfaceColors.Add(new SurfaceColorConfig
            {
                SurfaceKey = canonicalKey,
                HexColor = hex,
                ShadePct = shadePct,
                OpacityPct = opacityPct,
                BrightnessPct = brightnessPct
            });
        }

        public void ResetSurfaceColorToDefault(string surfaceKey)
        {
            if (!SurfaceColorCatalog.IsKnownSurfaceKey(surfaceKey)) return;
            SurfaceColorDescriptor d = SurfaceColorCatalog.GetDescriptor(surfaceKey);
            if (SurfaceColors == null) SurfaceColors = SurfaceColorCatalog.BuildDefaultList();
            UpsertSingleSurfaceEntry(d.Key, d.DefaultHex, d.DefaultShadePct, d.DefaultOpacityPct, d.DefaultBrightnessPct);
            if (SyncTabBannersTogether &&
                string.Equals(d.Category, SurfaceColorCatalog.CategoryTabBanner, StringComparison.OrdinalIgnoreCase))
            {
                string[] bKeys = new string[] { "banner.main_tabs", "banner.sub_tabs", "banner.subsub_tabs" };
                for (int i = 0; i < bKeys.Length; i++)
                {
                    SurfaceColorDescriptor bd = SurfaceColorCatalog.GetDescriptor(bKeys[i]);
                    UpsertSingleSurfaceEntry(bd.Key, bd.DefaultHex, bd.DefaultShadePct, bd.DefaultOpacityPct, bd.DefaultBrightnessPct);
                }
            }
            if (SyncMenuColorsWithPages && !string.IsNullOrEmpty(d.LinkedMenuKey))
            {
                SurfaceColorDescriptor md = SurfaceColorCatalog.GetDescriptor(d.LinkedMenuKey);
                UpsertSingleSurfaceEntry(md.Key, md.DefaultHex, md.DefaultShadePct, md.DefaultOpacityPct, md.DefaultBrightnessPct);
            }
            RebuildSurfaceIndex();
        }

        public void ResetAllSurfaceColorsToDefaults()
        {
            SurfaceColors = SurfaceColorCatalog.BuildDefaultList();
            RebuildSurfaceIndex();
        }

        public UserDisplaySettings Clone()
        {
            List<SurfaceColorConfig> clonedSurfaces = null;
            if (this.SurfaceColors != null)
            {
                clonedSurfaces = new List<SurfaceColorConfig>(this.SurfaceColors.Count);
                for (int i = 0; i < this.SurfaceColors.Count; i++)
                {
                    if (this.SurfaceColors[i] != null)
                    {
                        clonedSurfaces.Add(this.SurfaceColors[i].Clone());
                    }
                }
            }

            List<DashboardPanelSlotConfig> clonedDashPanels = new List<DashboardPanelSlotConfig>();
            if (this.DashboardPanels != null)
            {
                for (int i = 0; i < this.DashboardPanels.Count; i++)
                {
                    if (this.DashboardPanels[i] != null)
                    {
                        clonedDashPanels.Add(this.DashboardPanels[i].Clone());
                    }
                }
            }

            List<TableColumnVisibilityConfig> clonedHiddenCols = new List<TableColumnVisibilityConfig>();
            if (this.HiddenTableColumns != null)
            {
                for (int i = 0; i < this.HiddenTableColumns.Count; i++)
                {
                    if (this.HiddenTableColumns[i] != null)
                    {
                        clonedHiddenCols.Add(this.HiddenTableColumns[i].Clone());
                    }
                }
            }

            List<LeftSidebarSectionStyleConfig> clonedSidebarSecs = new List<LeftSidebarSectionStyleConfig>(3);
            if (this.LeftSidebarSections != null)
            {
                for (int i = 0; i < this.LeftSidebarSections.Count; i++)
                {
                    if (this.LeftSidebarSections[i] != null)
                    {
                        clonedSidebarSecs.Add(this.LeftSidebarSections[i].Clone());
                    }
                }
            }

            UserDisplaySettings copy = new UserDisplaySettings
            {
                PageTabFontSize = this.PageTabFontSize,
                AppFontSize = this.AppFontSize,
                FontSchemaVersion = this.FontSchemaVersion,
                UseLocalTimezone = this.UseLocalTimezone,
                DateFormatPattern = this.DateFormatPattern,
                SavedWindowWidth = this.SavedWindowWidth,
                SavedWindowHeight = this.SavedWindowHeight,
                ScreenshotSaveDirectory = this.ScreenshotSaveDirectory,
                DashboardBrightnessPct = this.DashboardBrightnessPct,
                TopBannerBrightnessPct = this.TopBannerBrightnessPct,
                MinimizedBannerBrightnessPct = this.MinimizedBannerBrightnessPct,
                GreenBrightnessPct = this.GreenBrightnessPct,
                RedBrightnessPct = this.RedBrightnessPct,
                AmberBrightnessPct = this.AmberBrightnessPct,
                CyanBrightnessPct = this.CyanBrightnessPct,
                NeutralBrightnessPct = this.NeutralBrightnessPct,
                IsLightMode = this.IsLightMode,
                LlmBottomBarPinned = this.LlmBottomBarPinned,
                UseFahrenheitTemp = this.UseFahrenheitTemp,
                CustomPsuWatts = this.CustomPsuWatts,
                PowerHistoryRange = this.PowerHistoryRange,
                EnableAiAvatar = this.EnableAiAvatar,
                AiAvatarPreset = this.AiAvatarPreset,
                TrafficMapCardFontSize = this.TrafficMapCardFontSize,
                AccessMapCardFontSize = this.AccessMapCardFontSize,
                DiscoveryMapCardFontSize = this.DiscoveryMapCardFontSize,
                DashboardSchemaVersion = this.DashboardSchemaVersion,
                DashboardTimeframePreset = this.DashboardTimeframePreset,
                DashboardCustomFromDateIso = this.DashboardCustomFromDateIso,
                DashboardCustomToDateIso = this.DashboardCustomToDateIso,
                DashboardPanels = clonedDashPanels,
                HiddenTableColumns = clonedHiddenCols,
                SidebarLayoutSchemaVersion = this.SidebarLayoutSchemaVersion,
                SidebarDockSide = this.SidebarDockSide,
                LeftSidebarSections = clonedSidebarSecs,
                SidebarDividerColorHex = this.SidebarDividerColorHex,
                SidebarDividerLengthPct = this.SidebarDividerLengthPct,
                SidebarDividerWidthPx = this.SidebarDividerWidthPx,
                SidebarDividerHeightPx = this.SidebarDividerHeightPx,
                GlobeLayersSchemaVersion = this.GlobeLayersSchemaVersion,
                ShowGlobeGalaxy = this.ShowGlobeGalaxy,
                ShowGlobeLonLat = this.ShowGlobeLonLat,
                ShowGlobeCapitals = this.ShowGlobeCapitals,
                ShowGlobeCities = this.ShowGlobeCities,
                ShowGlobeCountries = this.ShowGlobeCountries,
                SurfaceThemeSchemaVersion = this.SurfaceThemeSchemaVersion,
                SyncMenuColorsWithPages = this.SyncMenuColorsWithPages,
                SyncTabBannersTogether = this.SyncTabBannersTogether,
                SurfaceColors = clonedSurfaces
            };
            copy.ClampValid();
            return copy;
        }

        public static void UpdateLiveSurfaceColorFast(Action<UserDisplaySettings> mutator, bool persistToDiskNow)
        {
            if (mutator == null) return;
            lock (SyncLock)
            {
                if (_current == null)
                {
                    _current = LoadFromDiskInternal(GetUserSettingsFilePath());
                }
                mutator(_current);
                if (persistToDiskNow)
                {
                    SaveToDiskInternal(_current, GetUserSettingsFilePath());
                }
            }
            RaiseSurfaceColorsChanged();
        }

        public static void UpdateLivePreviewOnly(Action<UserDisplaySettings> mutator, bool notifyUi)
        {
            if (mutator == null) return;
            lock (SyncLock)
            {
                if (_current == null)
                {
                    _current = LoadFromDiskInternal(GetUserSettingsFilePath());
                }
                UserDisplaySettings next = _current.Clone();
                mutator(next);
                next.ClampValid();
                _current = next;
            }
            if (notifyUi)
            {
                RaiseSettingsChanged();
            }
        }

        public static bool FlushCurrentToDisk()
        {
            lock (SyncLock)
            {
                if (_current == null) return false;
                return SaveToDiskInternal(_current, GetUserSettingsFilePath());
            }
        }

        public static bool UpdateAndPersist(Action<UserDisplaySettings> mutator)
        {
            return UpdateAndPersist(mutator, true);
        }

        public static bool UpdateAndPersist(Action<UserDisplaySettings> mutator, bool notifyUi)
        {
            if (mutator == null) return false;
            bool ok;
            lock (SyncLock)
            {
                if (_current == null)
                {
                    _current = LoadFromDiskInternal(GetUserSettingsFilePath());
                }
                UserDisplaySettings next = _current.Clone();
                mutator(next);
                next.ClampValid();
                _current = next;
                ok = SaveToDiskInternal(_current, GetUserSettingsFilePath());
            }
            if (notifyUi)
            {
                RaiseSettingsChanged();
            }
            return ok;
        }

        private static void RaiseSettingsChanged()
        {
            Action h = SettingsChanged;
            if (h != null)
            {
                try { h(); } catch { }
            }
            RaiseSurfaceColorsChanged();
        }

        private static void RaiseSurfaceColorsChanged()
        {
            Action sh = SurfaceColorsChanged;
            if (sh != null)
            {
                try { sh(); } catch { }
            }
        }

        private static UserDisplaySettings LoadFromDiskInternal(string path)
        {
            string[] candidates = new string[] { path, path + ".bak" };
            for (int i = 0; i < candidates.Length; i++)
            {
                string p = candidates[i];
                try
                {
                    if (string.IsNullOrEmpty(p) || !File.Exists(p)) continue;
                    string raw = File.ReadAllText(p);
                    if (string.IsNullOrWhiteSpace(raw)) continue;
                    string trimmed = raw.Trim();
                    if (!trimmed.StartsWith("{", StringComparison.Ordinal) || !trimmed.EndsWith("}", StringComparison.Ordinal))
                        continue;

                    JavaScriptSerializer ser = new JavaScriptSerializer();
                    UserDisplaySettings parsed = ser.Deserialize<UserDisplaySettings>(trimmed);
                    if (parsed != null)
                    {
                        bool migratedSchema = false;
                        bool lacksSchemaKey = trimmed.IndexOf("\"FontSchemaVersion\"", StringComparison.OrdinalIgnoreCase) < 0;
                        bool lacksBrightnessKeys = trimmed.IndexOf("\"DashboardBrightnessPct\"", StringComparison.OrdinalIgnoreCase) < 0;
                        if (trimmed.IndexOf("\"LlmBottomBarPinned\"", StringComparison.OrdinalIgnoreCase) < 0)
                        {
                            parsed.LlmBottomBarPinned = true;
                        }
                        if (trimmed.IndexOf("\"SyncMenuColorsWithPages\"", StringComparison.OrdinalIgnoreCase) < 0)
                        {
                            parsed.SyncMenuColorsWithPages = true;
                        }
                        if (trimmed.IndexOf("\"SyncTabBannersTogether\"", StringComparison.OrdinalIgnoreCase) < 0)
                        {
                            parsed.SyncTabBannersTogether = true;
                        }
                        if (trimmed.IndexOf("\"DashboardSchemaVersion\"", StringComparison.OrdinalIgnoreCase) < 0 ||
                            parsed.DashboardSchemaVersion < CurrentDashboardSchemaVersion)
                        {
                            parsed.DashboardTimeframePreset = "live";
                            if (parsed.DashboardPanels != null) parsed.DashboardPanels.Clear();
                            parsed.DashboardSchemaVersion = CurrentDashboardSchemaVersion;
                            migratedSchema = true;
                        }
                        if (lacksBrightnessKeys)
                        {
                            parsed.ResetBrightnessDefaults();
                            migratedSchema = true;
                        }
                        if (lacksSchemaKey || parsed.FontSchemaVersion < CurrentFontSchemaVersion)
                        {
                            // Migrate untouched pre-v1.5.7 font & brightness defaults to new 16.0 Page Tab, 13.0 App font & tuned palette defaults
                            if (parsed.PageTabFontSize <= 0 ||
                                Math.Abs(parsed.PageTabFontSize - 14.0) < 0.06 ||
                                Math.Abs(parsed.PageTabFontSize - 12.6) < 0.06 ||
                                Math.Abs(parsed.PageTabFontSize - 11.6) < 0.06)
                            {
                                parsed.PageTabFontSize = DefaultPageTabFontSize;
                            }
                            if (trimmed.IndexOf("\"AppFontSize\"", StringComparison.OrdinalIgnoreCase) < 0 ||
                                parsed.AppFontSize <= 0 ||
                                Math.Abs(parsed.AppFontSize - 12.0) < 0.06)
                            {
                                parsed.AppFontSize = DefaultAppFontSize;
                            }
                            bool allOld100 = !lacksBrightnessKeys &&
                                Math.Abs(parsed.DashboardBrightnessPct - 100.0) < 0.1 &&
                                Math.Abs(parsed.TopBannerBrightnessPct - 100.0) < 0.1 &&
                                Math.Abs(parsed.MinimizedBannerBrightnessPct - 100.0) < 0.1 &&
                                Math.Abs(parsed.GreenBrightnessPct - 100.0) < 0.1 &&
                                Math.Abs(parsed.RedBrightnessPct - 100.0) < 0.1 &&
                                Math.Abs(parsed.AmberBrightnessPct - 100.0) < 0.1 &&
                                Math.Abs(parsed.CyanBrightnessPct - 100.0) < 0.1 &&
                                Math.Abs(parsed.NeutralBrightnessPct - 100.0) < 0.1;
                            if (allOld100)
                            {
                                parsed.ResetBrightnessDefaults();
                            }
                            parsed.FontSchemaVersion = CurrentFontSchemaVersion;
                            migratedSchema = true;
                        }
                        parsed.ClampValid();
                        if (migratedSchema)
                        {
                            try { SaveToDiskInternal(parsed, path); } catch { }
                        }
                        return parsed;
                    }
                }
                catch
                {
                }
            }

            UserDisplaySettings fresh = new UserDisplaySettings();
            fresh.ClampValid();
            return fresh;
        }

        private static bool SaveToDiskInternal(UserDisplaySettings cfg, string path)
        {
            if (cfg == null || string.IsNullOrEmpty(path)) return false;
            try
            {
                cfg.ClampValid();
                string dir = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                JavaScriptSerializer ser = new JavaScriptSerializer();
                string json = ser.Serialize(cfg);
                string tmp = path + ".tmp";
                string bak = path + ".bak";

                File.WriteAllText(tmp, json);
                if (File.Exists(path))
                {
                    try { File.Copy(path, bak, true); } catch { }
                    File.Delete(path);
                }
                File.Move(tmp, path);
                return true;
            }
            catch
            {
                return false;
            }
        }

        public string TimezoneShortBadge
        {
            get
            {
                if (!UseLocalTimezone) return "ZULU (UTC)";
                TimeSpan off = TimeZoneInfo.Local.GetUtcOffset(DateTime.Now);
                string sign = off >= TimeSpan.Zero ? "+" : "-";
                TimeSpan abs = off.Duration();
                return string.Format("LOCAL (UTC{0}{1:00}:{2:00})", sign, abs.Hours, abs.Minutes);
            }
        }

        public DateTime ConvertUtcToDisplayZone(DateTime dt)
        {
            DateTime utc = dt.Kind == DateTimeKind.Utc
                ? dt
                : (dt.Kind == DateTimeKind.Local ? dt.ToUniversalTime() : DateTime.SpecifyKind(dt, DateTimeKind.Utc));
            return UseLocalTimezone ? utc.ToLocalTime() : utc;
        }

        public string FormatDate(DateTime utcOrLocal)
        {
            DateTime disp = ConvertUtcToDisplayZone(utcOrLocal);
            string fmt = string.IsNullOrEmpty(DateFormatPattern) ? DefaultDateFormatPattern : DateFormatPattern;
            return disp.ToString(fmt, CultureInfo.InvariantCulture);
        }

        public string FormatTime(DateTime utcOrLocal)
        {
            DateTime disp = ConvertUtcToDisplayZone(utcOrLocal);
            return UseLocalTimezone
                ? disp.ToString("HH:mm:ss", CultureInfo.InvariantCulture)
                : (disp.ToString("HH:mm:ss", CultureInfo.InvariantCulture) + "Z");
        }

        public string FormatDateTime(DateTime utcOrLocal)
        {
            DateTime disp = ConvertUtcToDisplayZone(utcOrLocal);
            string fmt = string.IsNullOrEmpty(DateFormatPattern) ? DefaultDateFormatPattern : DateFormatPattern;
            string dateStr = disp.ToString(fmt, CultureInfo.InvariantCulture);
            string timeStr = disp.ToString("HH:mm:ss", CultureInfo.InvariantCulture);
            return UseLocalTimezone ? (dateStr + " " + timeStr) : (dateStr + " " + timeStr + "Z");
        }

        public static bool TryResolveTimestampUtc(string utcIso, string dateTimeLocalFallback, string timeOnlyLocalFallback, out DateTime resolvedUtc)
        {
            if (!string.IsNullOrWhiteSpace(utcIso))
            {
                DateTime isoDt;
                if (DateTime.TryParse(utcIso.Trim(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out isoDt))
                {
                    resolvedUtc = isoDt.Kind == DateTimeKind.Utc ? isoDt : isoDt.ToUniversalTime();
                    return true;
                }
            }

            if (!string.IsNullOrWhiteSpace(dateTimeLocalFallback))
            {
                string raw = dateTimeLocalFallback.Trim();
                if (raw != "—")
                {
                    DateTime locDt;
                    if (DateTime.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out locDt))
                    {
                        resolvedUtc = locDt.ToUniversalTime();
                        return true;
                    }
                }
            }

            if (!string.IsNullOrWhiteSpace(timeOnlyLocalFallback))
            {
                string tRaw = timeOnlyLocalFallback.Trim();
                TimeSpan ts;
                if (TimeSpan.TryParse(tRaw, CultureInfo.InvariantCulture, out ts))
                {
                    DateTime assumedLocal = DateTime.SpecifyKind(DateTime.Today.Add(ts), DateTimeKind.Local);
                    resolvedUtc = assumedLocal.ToUniversalTime();
                    return true;
                }
            }

            resolvedUtc = DateTime.MinValue;
            return false;
        }

        public string FormatRecordTime(string utcIso, string dateTimeLocalFallback, string timeOnlyLocalFallback)
        {
            DateTime utc;
            if (TryResolveTimestampUtc(utcIso, dateTimeLocalFallback, timeOnlyLocalFallback, out utc))
            {
                return FormatTime(utc);
            }
            return !string.IsNullOrEmpty(timeOnlyLocalFallback) ? timeOnlyLocalFallback : "—";
        }

        public string FormatRecordDateTime(string utcIso, string dateTimeLocalFallback, string timeOnlyLocalFallback)
        {
            DateTime utc;
            if (TryResolveTimestampUtc(utcIso, dateTimeLocalFallback, timeOnlyLocalFallback, out utc))
            {
                return FormatDateTime(utc);
            }
            if (!string.IsNullOrEmpty(dateTimeLocalFallback)) return dateTimeLocalFallback;
            if (!string.IsNullOrEmpty(timeOnlyLocalFallback)) return timeOnlyLocalFallback;
            return "—";
        }

        public string FormatRecordDateOnly(string utcIsoOrLocalDate)
        {
            if (string.IsNullOrWhiteSpace(utcIsoOrLocalDate) || utcIsoOrLocalDate == "—")
                return utcIsoOrLocalDate ?? "—";

            string s = utcIsoOrLocalDate.Trim();
            DateTime dt;
            if (s.EndsWith("Z", StringComparison.OrdinalIgnoreCase) || s.Contains("T"))
            {
                if (DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out dt))
                {
                    return FormatDate(dt.Kind == DateTimeKind.Utc ? dt : dt.ToUniversalTime());
                }
            }
            if (DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out dt))
            {
                return dt.ToString(string.IsNullOrEmpty(DateFormatPattern) ? DefaultDateFormatPattern : DateFormatPattern, CultureInfo.InvariantCulture);
            }
            return s;
        }

        /// <summary>
        /// Parses an optional date string and/or specific time string entered by the user in their
        /// active display timezone (Zulu UTC when UseLocalTimezone==false, Local when UseLocalTimezone==true),
        /// returning a canonical UTC DateTime for forensic range filtering.
        /// </summary>
        public bool TryParseQueryBoundaryUtc(string combinedDateOrTimeText, bool isEndBoundary, out DateTime boundaryUtc)
        {
            return TryParseQueryBoundaryUtc(combinedDateOrTimeText, null, isEndBoundary, null, out boundaryUtc);
        }

        public bool TryParseQueryBoundaryUtc(string dateText, string timeText, bool isEndBoundary, DateTime? referenceDayInDisplayZone, out DateTime boundaryUtc)
        {
            boundaryUtc = DateTime.MinValue;
            string dRaw = (dateText ?? "").Trim();
            string tRaw = (timeText ?? "").Trim();
            if (string.IsNullOrEmpty(dRaw) && string.IsNullOrEmpty(tRaw))
            {
                return false;
            }

            bool explicitZuluSuffix = false;
            if (tRaw.EndsWith("Z", StringComparison.OrdinalIgnoreCase))
            {
                explicitZuluSuffix = true;
                tRaw = tRaw.Substring(0, tRaw.Length - 1).Trim();
            }
            if (dRaw.EndsWith("Z", StringComparison.OrdinalIgnoreCase))
            {
                explicitZuluSuffix = true;
                dRaw = dRaw.Substring(0, dRaw.Length - 1).Trim();
            }

            // Support combined "YYYY-MM-DD HH:MM:SS" pasted directly into dateText when timeText is empty
            if (!string.IsNullOrEmpty(dRaw) && string.IsNullOrEmpty(tRaw))
            {
                DateTime fullParsed;
                string[] fullFmts = new string[]
                {
                    (DateFormatPattern ?? DefaultDateFormatPattern) + " HH:mm:ss",
                    (DateFormatPattern ?? DefaultDateFormatPattern) + " HH:mm",
                    "yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd HH:mm",
                    "yyyy/MM/dd HH:mm:ss", "yyyy/MM/dd HH:mm",
                    "MM/dd/yyyy HH:mm:ss", "MM/dd/yyyy HH:mm",
                    "M/d/yyyy HH:mm:ss", "M/d/yyyy HH:mm",
                    "dd/MM/yyyy HH:mm:ss", "dd/MM/yyyy HH:mm",
                    "dd MMM yyyy HH:mm:ss", "dd MMM yyyy HH:mm"
                };
                if (DateTime.TryParseExact(dRaw, fullFmts, CultureInfo.InvariantCulture, DateTimeStyles.None, out fullParsed) ||
                    (dRaw.Contains(":") && DateTime.TryParse(dRaw, CultureInfo.InvariantCulture, DateTimeStyles.None, out fullParsed)))
                {
                    if (isEndBoundary && dRaw.Split(':').Length == 2 && fullParsed.Second == 0)
                    {
                        fullParsed = fullParsed.AddSeconds(59.999);
                    }
                    bool treatAsUtc = explicitZuluSuffix || !UseLocalTimezone;
                    boundaryUtc = treatAsUtc
                        ? DateTime.SpecifyKind(fullParsed, DateTimeKind.Utc)
                        : DateTime.SpecifyKind(fullParsed, DateTimeKind.Local).ToUniversalTime();
                    return true;
                }
            }

            DateTime dateComponent;
            if (!string.IsNullOrEmpty(dRaw))
            {
                string[] dateFmts = new string[]
                {
                    DateFormatPattern ?? DefaultDateFormatPattern,
                    "yyyy-MM-dd",
                    "yyyy/MM/dd",
                    "MM/dd/yyyy",
                    "M/d/yyyy",
                    "dd/MM/yyyy",
                    "d/M/yyyy",
                    "dd MMM yyyy",
                    "d MMM yyyy",
                    "MMM dd, yyyy",
                    "MMM d, yyyy"
                };
                if (!DateTime.TryParseExact(dRaw, dateFmts, CultureInfo.InvariantCulture, DateTimeStyles.None, out dateComponent) &&
                    !DateTime.TryParse(dRaw, CultureInfo.InvariantCulture, DateTimeStyles.None, out dateComponent))
                {
                    return false;
                }
                dateComponent = dateComponent.Date;
            }
            else
            {
                DateTime nowDisp = ConvertUtcToDisplayZone(DateTime.UtcNow);
                dateComponent = (referenceDayInDisplayZone ?? nowDisp).Date;
            }

            TimeSpan timeComponent;
            if (!string.IsNullOrEmpty(tRaw))
            {
                string[] timeFmts = new string[] { @"hh\:mm\:ss", @"h\:mm\:ss", @"hh\:mm", @"h\:mm", @"hh\:mm\:ss\.fff" };
                if (!TimeSpan.TryParseExact(tRaw, timeFmts, CultureInfo.InvariantCulture, out timeComponent) &&
                    !TimeSpan.TryParse(tRaw, CultureInfo.InvariantCulture, out timeComponent))
                {
                    DateTime dtTimeOnly;
                    if (!DateTime.TryParse(tRaw, CultureInfo.InvariantCulture, DateTimeStyles.NoCurrentDateDefault, out dtTimeOnly))
                    {
                        return false;
                    }
                    timeComponent = dtTimeOnly.TimeOfDay;
                }
                // If user typed HH:MM without seconds on an end boundary, include the entire minute (:59.999)
                if (isEndBoundary && tRaw.Split(':').Length == 2)
                {
                    timeComponent = timeComponent.Add(TimeSpan.FromSeconds(59.999));
                }
            }
            else
            {
                timeComponent = isEndBoundary
                    ? new TimeSpan(0, 23, 59, 59, 999)
                    : TimeSpan.Zero;
            }

            DateTime combined = dateComponent.Add(timeComponent);
            bool asUtc = explicitZuluSuffix || !UseLocalTimezone;
            boundaryUtc = asUtc
                ? DateTime.SpecifyKind(combined, DateTimeKind.Utc)
                : DateTime.SpecifyKind(combined, DateTimeKind.Local).ToUniversalTime();
            return true;
        }
    }
}
