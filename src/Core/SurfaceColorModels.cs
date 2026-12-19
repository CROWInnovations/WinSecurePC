using System;
using System.Collections.Generic;
using System.Globalization;

namespace WinSecurePC.Core
{
    /// <summary>
    /// Persisted per-surface color, shading (value/depth), background opacity, and brightness (%)
    /// stored inside %LOCALAPPDATA%\WinSecurePC\user-settings.json.
    /// </summary>
    public sealed class SurfaceColorConfig
    {
        public string SurfaceKey { get; set; }
        public string HexColor { get; set; }
        public double ShadePct { get; set; }
        public double OpacityPct { get; set; }
        public double BrightnessPct { get; set; }

        public SurfaceColorConfig()
        {
            SurfaceKey = "";
            HexColor = "#38BDF8";
            ShadePct = 88.0;
            OpacityPct = 18.0;
            BrightnessPct = 125.0;
        }

        public SurfaceColorConfig Clone()
        {
            return new SurfaceColorConfig
            {
                SurfaceKey = SurfaceKey ?? "",
                HexColor = HexColor ?? "#38BDF8",
                ShadePct = ShadePct,
                OpacityPct = OpacityPct,
                BrightnessPct = BrightnessPct
            };
        }
    }

    public sealed class SurfaceColorDescriptor
    {
        public string Key { get; private set; }
        public string Category { get; private set; }
        public string AreaGroup { get; private set; }
        public string DisplayName { get; private set; }
        public string DefaultHex { get; private set; }
        public double DefaultShadePct { get; private set; }
        public double DefaultOpacityPct { get; private set; }
        public double DefaultBrightnessPct { get; private set; }
        public string LinkedMenuKey { get; private set; }

        public SurfaceColorDescriptor(
            string key,
            string category,
            string areaGroup,
            string displayName,
            string defaultHex,
            double defaultShadePct,
            double defaultOpacityPct,
            double defaultBrightnessPct,
            string linkedMenuKey)
        {
            Key = key;
            Category = category;
            AreaGroup = areaGroup;
            DisplayName = displayName;
            DefaultHex = defaultHex;
            DefaultShadePct = defaultShadePct;
            DefaultOpacityPct = defaultOpacityPct;
            DefaultBrightnessPct = defaultBrightnessPct;
            LinkedMenuKey = linkedMenuKey ?? "";
        }
    }

    /// <summary>
    /// Canonical catalog of every Tab Button Banner, Main Page, Sub-Page, Sub-Sub-Page, and Right-Click
    /// Menu Section in WinSecurePC (53 customizable surfaces), plus strict hex/HSV sanitization and shading math.
    /// </summary>
    public static class SurfaceColorCatalog
    {
        public const double MinShadePct = 18.0;
        public const double MaxShadePct = 100.0;
        public const double MinOpacityPct = 4.0;
        public const double MaxOpacityPct = 60.0;
        public const double MinSurfaceBrightnessPct = 50.0;
        public const double MaxSurfaceBrightnessPct = 180.0;
        public const double DefaultSurfaceBrightnessPct = 125.0;

        public const string CategoryTabBanner = "Tab Banner";
        public const string CategoryMainPage = "Main Page";
        public const string CategorySubPage = "Sub-Page";
        public const string CategorySubSubPage = "Sub-Sub-Page";
        public const string CategoryMenuSection = "Menu Section";

        private static readonly SurfaceColorDescriptor[] AllSurfaces = new SurfaceColorDescriptor[]
        {
            // 0. LIGHTER SKY-BLUE TAB BUTTON BANNERS (3 Tiers: Main Page Tabs, Sub-Page Tabs, Sub-Sub-Page Tabs)
            new SurfaceColorDescriptor("banner.main_tabs",   CategoryTabBanner, "Tab Button Banners", "Tab Banner → Main Page Button Strip",     "#9EFFF8", 79.0, 27.0, 135.0, ""),
            new SurfaceColorDescriptor("banner.sub_tabs",    CategoryTabBanner, "Tab Button Banners", "Tab Banner → Sub-Page Button Strip",      "#9EFFF8", 79.0, 27.0, 135.0, ""),
            new SurfaceColorDescriptor("banner.subsub_tabs", CategoryTabBanner, "Tab Button Banners", "Tab Banner → Sub-Sub-Page Button Strip",  "#9EFFF8", 79.0, 27.0, 135.0, ""),

            // 1. MAIN PAGES (13 Visible Top-Level Pages)
            new SurfaceColorDescriptor("page.dashboard",    CategoryMainPage, "Executive Overview", "Dashboard",                  "#7C3AED", 74.0, 15.0, 125.0, ""),
            new SurfaceColorDescriptor("page.live",         CategoryMainPage, "Traffic & Firewall", "Live Connections",           "#10B981", 72.0, 14.0, 125.0, "menu.utility"),
            new SurfaceColorDescriptor("page.lan",          CategoryMainPage, "Traffic & Firewall", "Local Network (LAN)",        "#60A5FA", 72.0, 14.0, 125.0, ""),
            new SurfaceColorDescriptor("page.blocked",      CategoryMainPage, "Traffic & Firewall", "Blocked",                    "#F43F5E", 72.0, 14.0, 125.0, "menu.firewall"),
            new SurfaceColorDescriptor("page.allowlist",    CategoryMainPage, "Traffic & Firewall", "Allowlist & System",         "#38BDF8", 72.0, 14.0, 125.0, ""),
            new SurfaceColorDescriptor("page.ignored",      CategoryMainPage, "Traffic & Firewall", "Ignored",                    "#94A3B8", 70.0, 13.0, 125.0, ""),
            new SurfaceColorDescriptor("page.logging",      CategoryMainPage, "Traffic & Firewall", "Logging",                    "#F59E0B", 72.0, 14.0, 125.0, ""),
            new SurfaceColorDescriptor("page.policies",     CategoryMainPage, "Policy & Perimeter", "Policies",                   "#14B8A6", 72.0, 14.0, 125.0, ""),
            new SurfaceColorDescriptor("page.forensics",    CategoryMainPage, "Forensics",          "Forensics",                  "#3B82F6", 74.0, 15.0, 125.0, "menu.forensics"),
            new SurfaceColorDescriptor("page.threat_vault", CategoryMainPage, "Threat Vault",       "Threat Vault",               "#F97316", 72.0, 14.0, 125.0, "menu.threat_vault"),
            new SurfaceColorDescriptor("page.llm",          CategoryMainPage, "AI & Deep Triage",   "LLM Analysis Deck",          "#8B5CF6", 74.0, 15.0, 125.0, "menu.verification"),
            new SurfaceColorDescriptor("page.admin",        CategoryMainPage, "Administration",     "Admin",                      "#A855F7", 74.0, 14.0, 125.0, ""),
            new SurfaceColorDescriptor("page.settings",     CategoryMainPage, "Settings",           "Settings",                   "#06B6D4", 72.0, 13.0, 125.0, ""),
            new SurfaceColorDescriptor("page.about",        CategoryMainPage, "Platform Info",      "About WinSecurePC",          "#2DD4BF", 70.0, 13.0, 125.0, ""),

            // 2. SUB-PAGES — FORENSICS (4 Sub-Pages)
            new SurfaceColorDescriptor("sub.forensics.network",  CategorySubPage, "Forensics", "Forensics → Network Traffic Analysis", "#FB7185", 74.0, 15.0, 125.0, ""),
            new SurfaceColorDescriptor("sub.forensics.local",    CategorySubPage, "Forensics", "Forensics → Local System Analysis",    "#38BDF8", 74.0, 15.0, 125.0, ""),
            new SurfaceColorDescriptor("sub.forensics.tracker",  CategorySubPage, "Forensics", "Forensics → Data Tracker",             "#2DD4BF", 72.0, 14.0, 125.0, ""),
            new SurfaceColorDescriptor("sub.forensics.heatmaps", CategorySubPage, "Forensics", "Forensics → Forensic Heatmaps",        "#818CF8", 74.0, 15.0, 125.0, ""),

            // 3. SUB-PAGES — THREAT VAULT (5 Sub-Pages)
            new SurfaceColorDescriptor("sub.vault.baseline",   CategorySubPage, "Threat Vault", "Threat Vault → System & Boot Baseline",   "#10B981", 72.0, 14.0, 125.0, ""),
            new SurfaceColorDescriptor("sub.vault.tripwires",  CategorySubPage, "Threat Vault", "Threat Vault → Trip Wires & Port Traps",  "#F59E0B", 72.0, 14.0, 125.0, ""),
            new SurfaceColorDescriptor("sub.vault.malware",    CategorySubPage, "Threat Vault", "Threat Vault → Encrypted Malware Vault",  "#EF4444", 72.0, 14.0, 125.0, ""),
            new SurfaceColorDescriptor("sub.vault.whitepaper", CategorySubPage, "Threat Vault", "Threat Vault → 5W1H WhitePaper & IOCs",   "#38BDF8", 72.0, 14.0, 125.0, ""),
            new SurfaceColorDescriptor("sub.vault.sandbox",    CategorySubPage, "Threat Vault", "Threat Vault → Honeypot Sandbox",         "#A855F7", 74.0, 15.0, 125.0, ""),

            // 4. SUB-PAGES — LLM ANALYSIS DECK (3 Sub-Pages)
            new SurfaceColorDescriptor("sub.llm.director",  CategorySubPage, "AI & Deep Triage", "LLM → Director & Sub-Agents",       "#A855F7", 74.0, 15.0, 125.0, ""),
            new SurfaceColorDescriptor("sub.llm.decisions", CategorySubPage, "AI & Deep Triage", "LLM → Traffic & Threat Decisions",  "#FB923C", 72.0, 14.0, 125.0, ""),
            new SurfaceColorDescriptor("sub.llm.map",       CategorySubPage, "AI & Deep Triage", "LLM → Forensic Discovery Map",      "#22D3EE", 72.0, 14.0, 125.0, ""),

            // 5. SUB-PAGES — SETTINGS (7 Sub-Pages)
            new SurfaceColorDescriptor("sub.settings.display",  CategorySubPage, "Settings", "Settings → Display & Software Logs",        "#10B981", 72.0, 13.0, 125.0, ""),
            new SurfaceColorDescriptor("sub.settings.colors",   CategorySubPage, "Settings", "Settings → Page, Sub-Page & Menu Colors",   "#EC4899", 74.0, 14.0, 125.0, ""),
            new SurfaceColorDescriptor("sub.settings.license",  CategorySubPage, "Settings", "Settings → License & Annual Renewal",       "#38BDF8", 72.0, 13.0, 125.0, ""),
            new SurfaceColorDescriptor("sub.settings.accounts", CategorySubPage, "Settings", "Settings → Accounts, Seats & Access",       "#A855F7", 74.0, 14.0, 125.0, ""),
            new SurfaceColorDescriptor("sub.settings.llm",      CategorySubPage, "Settings", "Settings → LLM Engine & Local GGUF",        "#8B5CF6", 72.0, 13.0, 125.0, ""),
            new SurfaceColorDescriptor("sub.settings.comms",    CategorySubPage, "Settings", "Settings → Emergency Alerts & Discord Bot", "#F59E0B", 72.0, 13.0, 125.0, ""),
            new SurfaceColorDescriptor("sub.settings.vault",    CategorySubPage, "Settings", "Settings → Threat Vault & Deception",       "#F97316", 72.0, 13.0, 125.0, ""),

            // 6. SUB-SUB-PAGES — FORENSIC HEATMAPS (4 Sub-Sub-Pages)
            new SurfaceColorDescriptor("sub.heatmap.world",    CategorySubSubPage, "Forensic Heatmaps", "Heatmaps → World Country Callouts",    "#3FFFB9", 72.0, 19.0, 125.0, ""),
            new SurfaceColorDescriptor("sub.heatmap.calendar", CategorySubSubPage, "Forensic Heatmaps", "Heatmaps → Calendar & Hourly Usage",   "#60A5FA", 72.0, 14.0, 125.0, ""),
            new SurfaceColorDescriptor("sub.heatmap.actors",   CategorySubSubPage, "Forensic Heatmaps", "Heatmaps → Services & Processes",      "#C084FC", 72.0, 14.0, 125.0, ""),
            new SurfaceColorDescriptor("sub.heatmap.matrix",   CategorySubSubPage, "Forensic Heatmaps", "Heatmaps → Blue-Team Exposure Matrix", "#FBBF24", 72.0, 14.0, 125.0, ""),

            // 7. SUB-SUB-PAGES — FORENSICS LOCAL SYSTEM DOCK VIEWS (5 Sub-Sub-Pages)
            new SurfaceColorDescriptor("subsub.local.all",      CategorySubSubPage, "Local System Dock", "Local System → All Telemetry Panels", "#38BDF8", 88.0, 18.0, 125.0, ""),
            new SurfaceColorDescriptor("subsub.local.timeline", CategorySubSubPage, "Local System Dock", "Local System → Access Timeline",      "#34D399", 88.0, 18.0, 125.0, ""),
            new SurfaceColorDescriptor("subsub.local.sources",  CategorySubSubPage, "Local System Dock", "Local System → Source IP Matrix",     "#60A5FA", 88.0, 18.0, 125.0, ""),
            new SurfaceColorDescriptor("subsub.local.accounts", CategorySubSubPage, "Local System Dock", "Local System → Account & Privilege",  "#FBBF24", 88.0, 18.0, 125.0, ""),
            new SurfaceColorDescriptor("subsub.local.ledger",   CategorySubSubPage, "Local System Dock", "Local System → Event & IP Ledger",    "#A78BFA", 88.0, 18.0, 125.0, ""),

            // 8. SUB-SUB-PAGES — LLM TRAFFIC & THREAT DECISION VIEWS (5 Sub-Sub-Pages)
            new SurfaceColorDescriptor("subsub.llm.all",        CategorySubSubPage, "LLM Decisions", "LLM Decisions → All Decisions",       "#38BDF8", 88.0, 18.0, 125.0, ""),
            new SurfaceColorDescriptor("subsub.llm.blocked",    CategorySubSubPage, "LLM Decisions", "LLM Decisions → Blocked / Stopped",   "#FB7185", 88.0, 18.0, 125.0, ""),
            new SurfaceColorDescriptor("subsub.llm.suspicious", CategorySubSubPage, "LLM Decisions", "LLM Decisions → Suspicious Alerts",   "#FBBF24", 88.0, 18.0, 125.0, ""),
            new SurfaceColorDescriptor("subsub.llm.allowed",    CategorySubSubPage, "LLM Decisions", "LLM Decisions → Allowed / Verified",  "#34D399", 88.0, 18.0, 125.0, ""),
            new SurfaceColorDescriptor("subsub.llm.binaries",   CategorySubSubPage, "LLM Decisions", "LLM Decisions → Services & Binaries", "#A78BFA", 88.0, 18.0, 125.0, ""),

            // 9. RIGHT-CLICK CONTEXT MENU HEADER & SECTIONS (6 Menu Areas — Matched to Main Page Areas by Default)
            new SurfaceColorDescriptor("menu.header",       CategoryMenuSection, "Right-Click Menu",  "Menu → Target Header Banner",                   "#0FB5FF", 59.0, 39.0, 135.0, ""),
            new SurfaceColorDescriptor("menu.forensics",    CategoryMenuSection, "Forensics",         "Menu → Forensic Analysis (Matches Forensics)",  "#3B82F6", 74.0, 19.0, 125.0, ""),
            new SurfaceColorDescriptor("menu.verification", CategoryMenuSection, "AI & Deep Triage",  "Menu → Verification & AI Triage (Matches LLM)", "#8B5CF6", 74.0, 19.0, 125.0, ""),
            new SurfaceColorDescriptor("menu.firewall",     CategoryMenuSection, "Traffic & Firewall","Menu → Firewall & Containment (Matches Blocked)","#F43F5E", 72.0, 18.0, 125.0, ""),
            new SurfaceColorDescriptor("menu.threat_vault", CategoryMenuSection, "Threat Vault",      "Menu → Threat Vault Actions (Matches Vault)",   "#F97316", 72.0, 18.0, 125.0, ""),
            new SurfaceColorDescriptor("menu.utility",      CategoryMenuSection, "Traffic & Firewall","Menu → Map, Screenshot & Clipboard Controls",   "#10B981", 72.0, 17.0, 125.0, "")
        };

        private static readonly Dictionary<string, SurfaceColorDescriptor> ByKey = BuildLookup();

        private static Dictionary<string, SurfaceColorDescriptor> BuildLookup()
        {
            Dictionary<string, SurfaceColorDescriptor> map = new Dictionary<string, SurfaceColorDescriptor>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < AllSurfaces.Length; i++)
            {
                map[AllSurfaces[i].Key] = AllSurfaces[i];
            }
            return map;
        }

        public static IList<SurfaceColorDescriptor> GetAllDescriptors()
        {
            return Array.AsReadOnly(AllSurfaces);
        }

        public static SurfaceColorDescriptor GetDescriptor(string key)
        {
            if (string.IsNullOrEmpty(key)) return AllSurfaces[3]; // page.live
            SurfaceColorDescriptor d;
            if (ByKey.TryGetValue(key.Trim(), out d)) return d;
            return AllSurfaces[3];
        }

        public static bool IsKnownSurfaceKey(string key)
        {
            if (string.IsNullOrWhiteSpace(key)) return false;
            return ByKey.ContainsKey(key.Trim());
        }

        public static bool IsTabBannerKey(string key)
        {
            if (string.IsNullOrWhiteSpace(key)) return false;
            SurfaceColorDescriptor d;
            return ByKey.TryGetValue(key.Trim(), out d) &&
                   string.Equals(d.Category, CategoryTabBanner, StringComparison.OrdinalIgnoreCase);
        }

        public static string GetMainTabSurfaceKey(int tabIndex)
        {
            switch (tabIndex)
            {
                case 0: return "page.live";
                case 1: return "page.blocked";
                case 2: return "page.logging";
                case 3: return "page.policies";
                case 4: return "page.allowlist";
                case 5: return "page.forensics";
                case 6: return "page.about";
                case 7: return "page.lan";
                case 8: return "page.ignored";
                case 9: return "page.forensics";
                case 10: return "page.settings";
                case 11: return "page.llm";
                case 12: return "page.threat_vault";
                case 13: return "page.dashboard";
                case 14: return "page.admin";
                default: return "page.live";
            }
        }

        public static string GetForensicsSubTabSurfaceKey(int subIndex)
        {
            switch (subIndex)
            {
                case 0: return "sub.forensics.network";
                case 1: return "sub.forensics.local";
                case 2: return "sub.forensics.tracker";
                case 3: return "sub.forensics.heatmaps";
                default: return "sub.forensics.network";
            }
        }

        public static string GetHeatmapModeSurfaceKey(int modeIndex)
        {
            switch (modeIndex)
            {
                case 0: return "sub.heatmap.world";
                case 1: return "sub.heatmap.calendar";
                case 2: return "sub.heatmap.actors";
                case 3: return "sub.heatmap.matrix";
                default: return "sub.heatmap.world";
            }
        }

        public static string GetLocalDockSubSubSurfaceKey(string dockSectionKey)
        {
            string k = (dockSectionKey ?? "ALL").Trim().ToUpperInvariant();
            switch (k)
            {
                case "TIMELINE": return "subsub.local.timeline";
                case "SOURCES":  return "subsub.local.sources";
                case "ACCOUNTS": return "subsub.local.accounts";
                case "LEDGER":   return "subsub.local.ledger";
                default:         return "subsub.local.all";
            }
        }

        public static string GetLlmDecisionSubSubSurfaceKey(int filterIndex)
        {
            switch (filterIndex)
            {
                case 1: return "subsub.llm.blocked";
                case 2: return "subsub.llm.suspicious";
                case 3: return "subsub.llm.allowed";
                case 4: return "subsub.llm.binaries";
                default: return "subsub.llm.all";
            }
        }

        public static string GetThreatVaultSubTabSurfaceKey(int subIndex)
        {
            switch (subIndex)
            {
                case 0: return "sub.vault.baseline";
                case 1: return "sub.vault.tripwires";
                case 2: return "sub.vault.malware";
                case 3: return "sub.vault.whitepaper";
                case 4: return "sub.vault.sandbox";
                default: return "sub.vault.baseline";
            }
        }

        public static string GetLlmSubTabSurfaceKey(int subIndex)
        {
            switch (subIndex)
            {
                case 0: return "sub.llm.director";
                case 1: return "sub.llm.decisions";
                case 2: return "sub.llm.map";
                default: return "sub.llm.director";
            }
        }

        public static string GetSettingsSubTabSurfaceKey(int subIndex)
        {
            switch (subIndex)
            {
                case 0: return "sub.settings.display";
                case 1: return "sub.settings.llm";
                case 2: return "sub.settings.comms";
                case 3: return "sub.settings.vault";
                case 4: return "sub.settings.colors";
                case 5: return "sub.settings.license";
                case 6: return "sub.settings.accounts";
                case 7: return "sub.settings.colors";
                default: return "sub.settings.display";
            }
        }

        /// <summary>
        /// Maps a right-click menu section heading to its canonical menu surface color key.
        /// </summary>
        public static string ClassifyMenuSectionSurfaceKey(string sectionTitle)
        {
            string s = (sectionTitle ?? "").Trim().ToUpperInvariant();
            if (string.IsNullOrEmpty(s)) return "menu.utility";
            if (s.IndexOf("FORENSIC ANALYSIS", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("CROSS-MAP", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("HEATMAP", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("PIVOTS", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("WORLD MAP", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("CALENDAR", StringComparison.Ordinal) >= 0)
            {
                return "menu.forensics";
            }
            if (s.IndexOf("VERIFICATION", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("TRIAGE", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("CRYPTOGRAPHIC", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("LLM", StringComparison.Ordinal) >= 0)
            {
                return "menu.verification";
            }
            if (s.IndexOf("VAULT", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("TRIP WIRE", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("TRIPWIRE", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("BASELINE", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("DECOY", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("WHITEPAPER", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("INCIDENT", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("SPECIMEN", StringComparison.Ordinal) >= 0)
            {
                return "menu.threat_vault";
            }
            if (s.IndexOf("FIREWALL", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("CONTAINMENT", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("POLICY", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("MUTE RULE", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("BLOCK", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("ALLOWLIST", StringComparison.Ordinal) >= 0 ||
                s.IndexOf("IGNORED", StringComparison.Ordinal) >= 0)
            {
                return "menu.firewall";
            }
            return "menu.utility";
        }

        public static bool TryParseHexRgb(string rawHex, out byte r, out byte g, out byte b)
        {
            r = 56;
            g = 189;
            b = 248;
            if (string.IsNullOrWhiteSpace(rawHex)) return false;
            string s = rawHex.Trim();
            if (s.StartsWith("#", StringComparison.Ordinal)) s = s.Substring(1);
            if (s.Length == 3)
            {
                s = new string(new char[] { s[0], s[0], s[1], s[1], s[2], s[2] });
            }
            if (s.Length != 6) return false;

            byte pr, pg, pb;
            if (!byte.TryParse(s.Substring(0, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out pr) ||
                !byte.TryParse(s.Substring(2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out pg) ||
                !byte.TryParse(s.Substring(4, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out pb))
            {
                return false;
            }
            r = pr;
            g = pg;
            b = pb;
            return true;
        }

        public static string NormalizeHexColor(string rawHex, string fallbackHex)
        {
            byte r, g, b;
            if (TryParseHexRgb(rawHex, out r, out g, out b))
            {
                return FormatHexRgb(r, g, b);
            }
            if (TryParseHexRgb(fallbackHex, out r, out g, out b))
            {
                return FormatHexRgb(r, g, b);
            }
            return "#38BDF8";
        }

        public static string FormatHexRgb(byte r, byte g, byte b)
        {
            return string.Format(CultureInfo.InvariantCulture, "#{0:X2}{1:X2}{2:X2}", r, g, b);
        }

        public static double ClampShadePct(double v, double fallback)
        {
            if (double.IsNaN(v) || double.IsInfinity(v) || v <= 0.0) return fallback;
            if (v < MinShadePct) return MinShadePct;
            if (v > MaxShadePct) return MaxShadePct;
            return Math.Round(v, 0);
        }

        public static double ClampOpacityPct(double v, double fallback)
        {
            if (double.IsNaN(v) || double.IsInfinity(v) || v <= 0.0) return fallback;
            if (v < MinOpacityPct) return MinOpacityPct;
            if (v > MaxOpacityPct) return MaxOpacityPct;
            return Math.Round(v, 0);
        }

        public static double ClampSurfaceBrightnessPct(double v, double fallback)
        {
            if (double.IsNaN(v) || double.IsInfinity(v) || v <= 0.0) return fallback;
            if (v < MinSurfaceBrightnessPct) return MinSurfaceBrightnessPct;
            if (v > MaxSurfaceBrightnessPct) return MaxSurfaceBrightnessPct;
            return Math.Round(v, 0);
        }

        public static List<SurfaceColorConfig> BuildDefaultList()
        {
            List<SurfaceColorConfig> list = new List<SurfaceColorConfig>(AllSurfaces.Length);
            for (int i = 0; i < AllSurfaces.Length; i++)
            {
                SurfaceColorDescriptor d = AllSurfaces[i];
                list.Add(new SurfaceColorConfig
                {
                    SurfaceKey = d.Key,
                    HexColor = d.DefaultHex,
                    ShadePct = d.DefaultShadePct,
                    OpacityPct = d.DefaultOpacityPct,
                    BrightnessPct = d.DefaultBrightnessPct
                });
            }
            return list;
        }

        public static List<SurfaceColorConfig> NormalizeAndMergeList(List<SurfaceColorConfig> incoming)
        {
            return NormalizeAndMergeList(incoming, false);
        }

        public static List<SurfaceColorConfig> NormalizeAndMergeList(List<SurfaceColorConfig> incoming, bool upgradeFromV510Defaults)
        {
            Dictionary<string, SurfaceColorConfig> customByKey = new Dictionary<string, SurfaceColorConfig>(StringComparer.OrdinalIgnoreCase);
            if (incoming != null)
            {
                int limit = Math.Min(incoming.Count, 192);
                for (int i = 0; i < limit; i++)
                {
                    SurfaceColorConfig item = incoming[i];
                    if (item == null || string.IsNullOrWhiteSpace(item.SurfaceKey)) continue;
                    string key = item.SurfaceKey.Trim();
                    SurfaceColorDescriptor desc;
                    if (!ByKey.TryGetValue(key, out desc)) continue;

                    string normHex = NormalizeHexColor(item.HexColor, desc.DefaultHex);
                    double normShade = ClampShadePct(item.ShadePct, desc.DefaultShadePct);
                    double normOpac = ClampOpacityPct(item.OpacityPct, desc.DefaultOpacityPct);
                    double normBright = ClampSurfaceBrightnessPct(item.BrightnessPct, desc.DefaultBrightnessPct);

                    // Seamless upgrade from v5.1.0/v5.1.1 defaults (Shade ~70..76, Opacity ~13..22) to v5.2.0 +25% brighter defaults
                    if (upgradeFromV510Defaults &&
                        string.Equals(normHex, desc.DefaultHex, StringComparison.OrdinalIgnoreCase) &&
                        normShade <= 77.0 &&
                        normOpac <= 23.0)
                    {
                        normShade = desc.DefaultShadePct;
                        normOpac = desc.DefaultOpacityPct;
                        normBright = desc.DefaultBrightnessPct;
                    }

                    customByKey[desc.Key] = new SurfaceColorConfig
                    {
                        SurfaceKey = desc.Key,
                        HexColor = normHex,
                        ShadePct = normShade,
                        OpacityPct = normOpac,
                        BrightnessPct = normBright
                    };
                }
            }

            List<SurfaceColorConfig> merged = new List<SurfaceColorConfig>(AllSurfaces.Length);
            for (int i = 0; i < AllSurfaces.Length; i++)
            {
                SurfaceColorDescriptor d = AllSurfaces[i];
                SurfaceColorConfig found;
                if (customByKey.TryGetValue(d.Key, out found))
                {
                    merged.Add(found);
                }
                else
                {
                    merged.Add(new SurfaceColorConfig
                    {
                        SurfaceKey = d.Key,
                        HexColor = d.DefaultHex,
                        ShadePct = d.DefaultShadePct,
                        OpacityPct = d.DefaultOpacityPct,
                        BrightnessPct = d.DefaultBrightnessPct
                    });
                }
            }
            return merged;
        }

        public static bool IsAtDefault(SurfaceColorConfig cfg)
        {
            if (cfg == null || string.IsNullOrEmpty(cfg.SurfaceKey)) return true;
            SurfaceColorDescriptor d = GetDescriptor(cfg.SurfaceKey);
            double effBright = cfg.BrightnessPct <= 0.0 ? d.DefaultBrightnessPct : cfg.BrightnessPct;
            return string.Equals(NormalizeHexColor(cfg.HexColor, d.DefaultHex), d.DefaultHex, StringComparison.OrdinalIgnoreCase) &&
                   Math.Abs(cfg.ShadePct - d.DefaultShadePct) < 0.5 &&
                   Math.Abs(cfg.OpacityPct - d.DefaultOpacityPct) < 0.5 &&
                   Math.Abs(effBright - d.DefaultBrightnessPct) < 0.5;
        }

        public static void RgbToHsv(byte r, byte g, byte b, out double hDeg, out double sUnit, out double vUnit)
        {
            double rf = r / 255.0;
            double gf = g / 255.0;
            double bf = b / 255.0;

            double max = Math.Max(rf, Math.Max(gf, bf));
            double min = Math.Min(rf, Math.Min(gf, bf));
            double delta = max - min;

            vUnit = max;
            sUnit = max <= 0.0001 ? 0.0 : (delta / max);

            if (delta <= 0.0001)
            {
                hDeg = 0.0;
                return;
            }

            double h;
            if (Math.Abs(max - rf) < 0.0001)
            {
                h = 60.0 * (((gf - bf) / delta) % 6.0);
            }
            else if (Math.Abs(max - gf) < 0.0001)
            {
                h = 60.0 * (((bf - rf) / delta) + 2.0);
            }
            else
            {
                h = 60.0 * (((rf - gf) / delta) + 4.0);
            }
            if (h < 0.0) h += 360.0;
            hDeg = h;
        }

        public static void HsvToRgb(double hDeg, double sUnit, double vUnit, out byte r, out byte g, out byte b)
        {
            double h = hDeg % 360.0;
            if (h < 0.0) h += 360.0;
            double s = sUnit < 0.0 ? 0.0 : (sUnit > 1.0 ? 1.0 : sUnit);
            double v = vUnit < 0.0 ? 0.0 : (vUnit > 1.0 ? 1.0 : vUnit);

            double c = v * s;
            double x = c * (1.0 - Math.Abs(((h / 60.0) % 2.0) - 1.0));
            double m = v - c;

            double rf = 0.0, gf = 0.0, bf = 0.0;
            if (h < 60.0) { rf = c; gf = x; bf = 0.0; }
            else if (h < 120.0) { rf = x; gf = c; bf = 0.0; }
            else if (h < 180.0) { rf = 0.0; gf = c; bf = x; }
            else if (h < 240.0) { rf = 0.0; gf = x; bf = c; }
            else if (h < 300.0) { rf = x; gf = 0.0; bf = c; }
            else { rf = c; gf = 0.0; bf = x; }

            r = ClampToByte((rf + m) * 255.0);
            g = ClampToByte((gf + m) * 255.0);
            b = ClampToByte((bf + m) * 255.0);
        }

        private static byte ClampToByte(double v)
        {
            if (v <= 0.0) return 0;
            if (v >= 255.0) return 255;
            return (byte)Math.Round(v);
        }
    }
}
