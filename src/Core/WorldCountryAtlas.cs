using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Text;

namespace WinSecurePC.Core
{
    public sealed class WorldCountryFeature
    {
        public string Iso2 { get; set; }
        public string Name { get; set; }
        public double LabelLon { get; set; }
        public double LabelLat { get; set; }
        /// <summary>
        /// Each ring is packed as [lon100_0, lat100_0, lon100_1, lat100_1, ...] where deg = value / 100.0.
        /// </summary>
        public List<short[]> RingsLonLat100 { get; set; }

        public WorldCountryFeature()
        {
            Iso2 = "";
            Name = "";
            RingsLonLat100 = new List<short[]>();
        }
    }

    public sealed class WorldAdmin1Feature
    {
        public string CountryIso2 { get; set; }
        public string Name { get; set; }
        public double LabelLon { get; set; }
        public double LabelLat { get; set; }
        public double MinLon { get; set; }
        public double MaxLon { get; set; }
        public double MinLat { get; set; }
        public double MaxLat { get; set; }
        public List<short[]> RingsLonLat100 { get; set; }

        public WorldAdmin1Feature()
        {
            CountryIso2 = "";
            Name = "";
            RingsLonLat100 = new List<short[]>();
        }
    }

    public sealed class WorldCityFeature
    {
        public string CountryIso2 { get; set; }
        public string Name { get; set; }
        public string Admin1Name { get; set; }
        public double Lon { get; set; }
        public double Lat { get; set; }
        public int ScaleRank { get; set; }
        public bool IsCapital { get; set; }

        public WorldCityFeature()
        {
            CountryIso2 = "";
            Name = "";
            Admin1Name = "";
        }
    }

    /// <summary>
    /// Loads WinSecurePC's offline Public Domain (CC0) Natural Earth World Vector Atlas:
    ///   - data\world-countries.bin    (WSPMAP01, 241 sovereign countries, 1:50m)
    ///   - data\world-admin1.bin.gz    (WSPADM01, ~4,500+ states, provinces & prefectures, 1:10m)
    ///   - data\world-cities.bin       (WSPCTN01, ~1,250 world cities & capitals, 1:50m)
    /// Zero cloud dependency, zero telemetry, 100% GitHub open-source license compatible.
    /// </summary>
    public sealed class WorldCountryAtlas
    {
        private static readonly object LoadLock = new object();
        private static WorldCountryAtlas _cached;

        private readonly List<WorldCountryFeature> _features = new List<WorldCountryFeature>();
        private readonly Dictionary<string, WorldCountryFeature> _byIso = new Dictionary<string, WorldCountryFeature>(StringComparer.OrdinalIgnoreCase);

        private readonly List<WorldAdmin1Feature> _admin1All = new List<WorldAdmin1Feature>();
        private readonly Dictionary<string, List<WorldAdmin1Feature>> _admin1ByIso = new Dictionary<string, List<WorldAdmin1Feature>>(StringComparer.OrdinalIgnoreCase);

        private readonly List<WorldCityFeature> _citiesAll = new List<WorldCityFeature>();
        private readonly Dictionary<string, List<WorldCityFeature>> _citiesByIso = new Dictionary<string, List<WorldCityFeature>>(StringComparer.OrdinalIgnoreCase);

        public IList<WorldCountryFeature> Features { get { return _features; } }
        public IList<WorldAdmin1Feature> Admin1Regions { get { return _admin1All; } }
        public IList<WorldCityFeature> Cities { get { return _citiesAll; } }
        public int CountryCount { get { return _features.Count; } }
        public int Admin1Count { get { return _admin1All.Count; } }
        public int CityCount { get { return _citiesAll.Count; } }
        public int TotalRingCount { get; private set; }
        public int TotalVertexCount { get; private set; }
        public string SourcePath { get; private set; }

        public bool TryGetFeature(string iso2, out WorldCountryFeature feature)
        {
            feature = null;
            if (string.IsNullOrWhiteSpace(iso2)) return false;
            return _byIso.TryGetValue(iso2.Trim(), out feature);
        }

        public IList<WorldAdmin1Feature> GetAdmin1ForCountry(string iso2)
        {
            List<WorldAdmin1Feature> list;
            if (!string.IsNullOrWhiteSpace(iso2) && _admin1ByIso.TryGetValue(iso2.Trim(), out list))
            {
                return list;
            }
            return new List<WorldAdmin1Feature>(0);
        }

        public IList<WorldCityFeature> GetCitiesForCountry(string iso2)
        {
            List<WorldCityFeature> list;
            if (!string.IsNullOrWhiteSpace(iso2) && _citiesByIso.TryGetValue(iso2.Trim(), out list))
            {
                return list;
            }
            return new List<WorldCityFeature>(0);
        }

        /// <summary>
        /// Computes smart cartographic mainland focus bounds for a clicked country so multi-hemisphere
        /// territories (e.g. US Guam/Alaska, French Guiana, Dutch Caribbean) don't zoom the map out.
        /// </summary>
        public bool TryGetCountryFocusBounds(string iso2, out double minLon, out double maxLon, out double minLat, out double maxLat)
        {
            minLon = -180; maxLon = 180; minLat = -58; maxLat = 84;
            if (string.IsNullOrWhiteSpace(iso2)) return false;
            string cc = iso2.Trim().ToUpperInvariant();

            if (cc == "US") { minLon = -126.0; maxLon = -66.0; minLat = 24.0; maxLat = 50.0; return true; }
            if (cc == "FR") { minLon = -5.8; maxLon = 9.9; minLat = 41.2; maxLat = 51.4; return true; }
            if (cc == "NL") { minLon = 3.1; maxLon = 7.4; minLat = 50.6; maxLat = 53.7; return true; }
            if (cc == "GB") { minLon = -8.6; maxLon = 2.2; minLat = 49.7; maxLat = 61.0; return true; }
            if (cc == "RU") { minLon = 19.0; maxLon = 178.0; minLat = 41.0; maxLat = 76.0; return true; }
            if (cc == "NO") { minLon = 4.2; maxLon = 31.5; minLat = 57.8; maxLat = 71.5; return true; }
            if (cc == "JP") { minLon = 128.0; maxLon = 146.5; minLat = 30.0; maxLat = 46.0; return true; }
            if (cc == "AU") { minLon = 112.0; maxLon = 155.0; minLat = -44.2; maxLat = -10.2; return true; }
            if (cc == "NZ") { minLon = 165.5; maxLon = 179.0; minLat = -47.5; maxLat = -34.0; return true; }
            if (cc == "PT") { minLon = -9.8; maxLon = -6.0; minLat = 36.8; maxLat = 42.3; return true; }
            if (cc == "ES") { minLon = -9.6; maxLon = 4.5; minLat = 35.8; maxLat = 44.0; return true; }
            if (cc == "DK") { minLon = 7.8; maxLon = 15.4; minLat = 54.4; maxLat = 57.9; return true; }
            if (cc == "CA") { minLon = -141.0; maxLon = -52.5; minLat = 41.7; maxLat = 72.0; return true; }

            WorldCountryFeature feat;
            if (!TryGetFeature(cc, out feat) || feat.RingsLonLat100 == null || feat.RingsLonLat100.Count == 0)
            {
                return false;
            }

            // Pick bounds covering rings near the country's cartographer label point (or all rings if compact)
            double cLon = feat.LabelLon;
            double cLat = feat.LabelLat;
            double loX = 180, hiX = -180, loY = 90, hiY = -90;
            bool any = false;

            for (int ri = 0; ri < feat.RingsLonLat100.Count; ri++)
            {
                short[] r = feat.RingsLonLat100[ri];
                if (r == null || r.Length < 6) continue;
                double rLoX = 180, rHiX = -180, rLoY = 90, rHiY = -90;
                for (int vi = 0; vi + 1 < r.Length; vi += 2)
                {
                    double x = r[vi] / 100.0;
                    double y = r[vi + 1] / 100.0;
                    if (x < rLoX) rLoX = x;
                    if (x > rHiX) rHiX = x;
                    if (y < rLoY) rLoY = y;
                    if (y > rHiY) rHiY = y;
                }
                if (feat.RingsLonLat100.Count > 1 && (Math.Abs((rLoX + rHiX) * 0.5 - cLon) > 38.0 || Math.Abs((rLoY + rHiY) * 0.5 - cLat) > 25.0))
                {
                    continue;
                }
                if (rLoX < loX) loX = rLoX;
                if (rHiX > hiX) hiX = rHiX;
                if (rLoY < loY) loY = rLoY;
                if (rHiY > hiY) hiY = rHiY;
                any = true;
            }

            if (!any)
            {
                loX = cLon - 3.0; hiX = cLon + 3.0;
                loY = cLat - 2.0; hiY = cLat + 2.0;
            }
            // Enforce comfortable minimum span for tiny nations (Singapore, Luxembourg, Malta)
            if (hiX - loX < 3.5) { double mid = (loX + hiX) * 0.5; loX = mid - 1.75; hiX = mid + 1.75; }
            if (hiY - loY < 2.2) { double mid = (loY + hiY) * 0.5; loY = mid - 1.1; hiY = mid + 1.1; }

            minLon = Math.Max(-180.0, loX);
            maxLon = Math.Min(180.0, hiX);
            minLat = Math.Max(-58.0, loY);
            maxLat = Math.Min(84.0, hiY);
            return true;
        }

        public static WorldCountryAtlas LoadDefault(string baseDirOptional)
        {
            lock (LoadLock)
            {
                if (_cached != null && _cached.CountryCount > 0)
                {
                    return _cached;
                }

                string path = ResolveDataFile(baseDirOptional, "world-countries.bin");
                if (!string.IsNullOrEmpty(path) && File.Exists(path))
                {
                    WorldCountryAtlas loaded = LoadFromFile(path);
                    if (loaded != null && loaded.CountryCount > 0)
                    {
                        string admin1Path = ResolveDataFile(baseDirOptional, "world-admin1.bin.gz");
                        if (!string.IsNullOrEmpty(admin1Path) && File.Exists(admin1Path))
                        {
                            loaded.LoadAdmin1FromFile(admin1Path);
                        }
                        string citiesPath = ResolveDataFile(baseDirOptional, "world-cities.bin");
                        if (!string.IsNullOrEmpty(citiesPath) && File.Exists(citiesPath))
                        {
                            loaded.LoadCitiesFromFile(citiesPath);
                        }
                        _cached = loaded;
                        return _cached;
                    }
                }
                return new WorldCountryAtlas();
            }
        }

        public static string ResolveAtlasPath(string startDir)
        {
            return ResolveDataFile(startDir, "world-countries.bin");
        }

        public static string ResolveDataFile(string startDir, string fileName)
        {
            string asmDir = null;
            try
            {
                string loc = typeof(WorldCountryAtlas).Assembly.Location;
                if (!string.IsNullOrEmpty(loc)) asmDir = Path.GetDirectoryName(loc);
            }
            catch { }

            string[] roots = new string[]
            {
                startDir,
                asmDir,
                AppDomain.CurrentDomain.BaseDirectory
            };

            for (int r = 0; r < roots.Length; r++)
            {
                string cur = roots[r];
                for (int depth = 0; depth < 4 && !string.IsNullOrEmpty(cur); depth++)
                {
                    string cand = Path.Combine(cur, "data", fileName);
                    if (File.Exists(cand)) return cand;
                    DirectoryInfo parent = Directory.GetParent(cur);
                    cur = parent != null ? parent.FullName : null;
                }
            }
            return null;
        }

        public static WorldCountryAtlas LoadFromFile(string path)
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return new WorldCountryAtlas();
            WorldCountryAtlas atlas = new WorldCountryAtlas { SourcePath = path };
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (BinaryReader br = new BinaryReader(fs, Encoding.UTF8))
                {
                    byte[] magic = br.ReadBytes(8);
                    if (magic == null || magic.Length != 8 || Encoding.ASCII.GetString(magic) != "WSPMAP01")
                    {
                        return atlas;
                    }

                    ushort countryCount = br.ReadUInt16();
                    int ringsSum = 0;
                    int vertsSum = 0;

                    for (int c = 0; c < countryCount; c++)
                    {
                        byte isoLen = br.ReadByte();
                        string iso = Encoding.UTF8.GetString(br.ReadBytes(isoLen)).Trim().ToUpperInvariant();
                        byte nameLen = br.ReadByte();
                        string name = Encoding.UTF8.GetString(br.ReadBytes(nameLen)).Trim();
                        double lblLon = br.ReadInt16() / 100.0;
                        double lblLat = br.ReadInt16() / 100.0;

                        ushort ringCount = br.ReadUInt16();
                        List<short[]> rings = new List<short[]>(ringCount);
                        for (int ri = 0; ri < ringCount; ri++)
                        {
                            ushort vCount = br.ReadUInt16();
                            short[] coords = new short[vCount * 2];
                            for (int vi = 0; vi < vCount; vi++)
                            {
                                coords[vi * 2] = br.ReadInt16();
                                coords[vi * 2 + 1] = br.ReadInt16();
                            }
                            rings.Add(coords);
                            vertsSum += vCount;
                        }
                        ringsSum += ringCount;

                        WorldCountryFeature feat = new WorldCountryFeature
                        {
                            Iso2 = iso,
                            Name = name,
                            LabelLon = lblLon,
                            LabelLat = lblLat,
                            RingsLonLat100 = rings
                        };
                        atlas._features.Add(feat);
                        if (!string.IsNullOrEmpty(iso) && !atlas._byIso.ContainsKey(iso))
                        {
                            atlas._byIso[iso] = feat;
                        }
                    }

                    atlas.TotalRingCount = ringsSum;
                    atlas.TotalVertexCount = vertsSum;
                }
            }
            catch
            {
                return new WorldCountryAtlas();
            }
            return atlas;
        }

        private void LoadAdmin1FromFile(string path)
        {
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (GZipStream gz = new GZipStream(fs, CompressionMode.Decompress))
                using (BufferedStream bs = new BufferedStream(gz, 65536))
                using (BinaryReader br = new BinaryReader(bs, Encoding.UTF8))
                {
                    byte[] magic = br.ReadBytes(8);
                    if (magic == null || magic.Length != 8 || Encoding.ASCII.GetString(magic) != "WSPADM01") return;

                    ushort count = br.ReadUInt16();
                    for (int i = 0; i < count; i++)
                    {
                        byte isoLen = br.ReadByte();
                        string iso = Encoding.UTF8.GetString(br.ReadBytes(isoLen)).Trim().ToUpperInvariant();
                        byte nmLen = br.ReadByte();
                        string name = Encoding.UTF8.GetString(br.ReadBytes(nmLen)).Trim();
                        double lblLon = br.ReadInt16() / 100.0;
                        double lblLat = br.ReadInt16() / 100.0;
                        double minLon = br.ReadInt16() / 100.0;
                        double maxLon = br.ReadInt16() / 100.0;
                        double minLat = br.ReadInt16() / 100.0;
                        double maxLat = br.ReadInt16() / 100.0;

                        ushort ringCount = br.ReadUInt16();
                        List<short[]> rings = new List<short[]>(ringCount);
                        for (int ri = 0; ri < ringCount; ri++)
                        {
                            ushort vCount = br.ReadUInt16();
                            short[] coords = new short[vCount * 2];
                            for (int vi = 0; vi < vCount; vi++)
                            {
                                coords[vi * 2] = br.ReadInt16();
                                coords[vi * 2 + 1] = br.ReadInt16();
                            }
                            rings.Add(coords);
                        }

                        WorldAdmin1Feature f = new WorldAdmin1Feature
                        {
                            CountryIso2 = iso,
                            Name = name,
                            LabelLon = lblLon,
                            LabelLat = lblLat,
                            MinLon = minLon,
                            MaxLon = maxLon,
                            MinLat = minLat,
                            MaxLat = maxLat,
                            RingsLonLat100 = rings
                        };
                        _admin1All.Add(f);
                        List<WorldAdmin1Feature> byC;
                        if (!_admin1ByIso.TryGetValue(iso, out byC))
                        {
                            byC = new List<WorldAdmin1Feature>();
                            _admin1ByIso[iso] = byC;
                        }
                        byC.Add(f);
                    }
                }
            }
            catch
            {
            }
        }

        private void LoadCitiesFromFile(string path)
        {
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (BinaryReader br = new BinaryReader(fs, Encoding.UTF8))
                {
                    byte[] magic = br.ReadBytes(8);
                    if (magic == null || magic.Length != 8 || Encoding.ASCII.GetString(magic) != "WSPCTN01") return;

                    ushort count = br.ReadUInt16();
                    for (int i = 0; i < count; i++)
                    {
                        byte isoLen = br.ReadByte();
                        string iso = Encoding.UTF8.GetString(br.ReadBytes(isoLen)).Trim().ToUpperInvariant();
                        byte nmLen = br.ReadByte();
                        string name = Encoding.UTF8.GetString(br.ReadBytes(nmLen)).Trim();
                        byte a1Len = br.ReadByte();
                        string a1 = a1Len > 0 ? Encoding.UTF8.GetString(br.ReadBytes(a1Len)).Trim() : "";
                        double lon = br.ReadInt16() / 100.0;
                        double lat = br.ReadInt16() / 100.0;
                        int rank = br.ReadByte();
                        bool isCap = br.ReadByte() != 0;

                        WorldCityFeature cf = new WorldCityFeature
                        {
                            CountryIso2 = iso,
                            Name = name,
                            Admin1Name = a1,
                            Lon = lon,
                            Lat = lat,
                            ScaleRank = rank,
                            IsCapital = isCap
                        };
                        _citiesAll.Add(cf);
                        List<WorldCityFeature> byC;
                        if (!_citiesByIso.TryGetValue(iso, out byC))
                        {
                            byC = new List<WorldCityFeature>();
                            _citiesByIso[iso] = byC;
                        }
                        byC.Add(cf);
                    }
                }
            }
            catch
            {
            }
        }
    }
}
