<#
.SYNOPSIS
  Converts Public Domain (CC0) Natural Earth 1:10m Admin-1 States/Provinces/Prefectures
  and 1:50m Populated Places (Cities) into WinSecurePC's compact offline binary files:
    - data\world-admin1.bin.gz (WSPADM01)
    - data\world-cities.bin    (WSPCTN01)
  License: Natural Earth data is Public Domain (CC0) — 100% GitHub open-source license compatible.
#>
param(
    [string]$Admin1GeoJson = "",
    [string]$CitiesGeoJson = "",
    [string]$OutAdmin1BinGz = "C:\CODEX\WinSecurePC\data\world-admin1.bin.gz",
    [string]$OutCitiesBin = "C:\CODEX\WinSecurePC\data\world-cities.bin",
    [double]$SimplifyEpsilonDeg = 0.055
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Web.Extensions

$csCode = @"
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Web.Script.Serialization;

public static class Admin1AndCitiesPacker
{
    private struct Pt { public double X; public double Y; }

    private static double PerpDist(Pt p, Pt a, Pt b)
    {
        double dx = b.X - a.X;
        double dy = b.Y - a.Y;
        if (Math.Abs(dx) < 1e-9 && Math.Abs(dy) < 1e-9)
        {
            double px = p.X - a.X;
            double py = p.Y - a.Y;
            return Math.Sqrt(px * px + py * py);
        }
        double t = ((p.X - a.X) * dx + (p.Y - a.Y) * dy) / (dx * dx + dy * dy);
        if (t < 0.0) t = 0.0;
        if (t > 1.0) t = 1.0;
        double cx = a.X + t * dx;
        double cy = a.Y + t * dy;
        double ex = p.X - cx;
        double ey = p.Y - cy;
        return Math.Sqrt(ex * ex + ey * ey);
    }

    private static void DpRecurse(List<Pt> pts, int first, int last, double eps, bool[] keep)
    {
        double maxD = -1.0;
        int idx = -1;
        for (int i = first + 1; i < last; i++)
        {
            double d = PerpDist(pts[i], pts[first], pts[last]);
            if (d > maxD) { maxD = d; idx = i; }
        }
        if (maxD > eps && idx > first)
        {
            keep[idx] = true;
            DpRecurse(pts, first, idx, eps, keep);
            DpRecurse(pts, idx, last, eps, keep);
        }
    }

    private static List<Pt> SimplifyRing(List<Pt> ring, double eps)
    {
        if (ring.Count <= 5) return ring;
        bool[] keep = new bool[ring.Count];
        keep[0] = true;
        keep[ring.Count - 1] = true;
        DpRecurse(ring, 0, ring.Count - 1, eps, keep);
        List<Pt> outPts = new List<Pt>();
        for (int i = 0; i < ring.Count; i++)
            if (keep[i]) outPts.Add(ring[i]);
        return outPts.Count >= 4 ? outPts : ring;
    }

    private static double RingAreaAbs(List<Pt> ring)
    {
        double sum = 0.0;
        for (int i = 0; i < ring.Count - 1; i++)
            sum += (ring[i].X * ring[i + 1].Y) - (ring[i + 1].X * ring[i].Y);
        return Math.Abs(sum) * 0.5;
    }

    private static List<Pt> ParseRing(object ringObj)
    {
        ArrayList arr = ringObj as ArrayList;
        List<Pt> pts = new List<Pt>();
        if (arr == null) return pts;
        for (int i = 0; i < arr.Count; i++)
        {
            ArrayList pair = arr[i] as ArrayList;
            if (pair == null || pair.Count < 2) continue;
            double lon = Math.Max(-180.0, Math.Min(180.0, Convert.ToDouble(pair[0])));
            double lat = Math.Max(-85.0, Math.Min(85.0, Convert.ToDouble(pair[1])));
            pts.Add(new Pt { X = lon, Y = lat });
        }
        return pts;
    }

    private static string GetStr(IDictionary<string, object> d, params string[] keys)
    {
        for (int i = 0; i < keys.Length; i++)
        {
            if (d.ContainsKey(keys[i]) && d[keys[i]] != null)
            {
                string s = d[keys[i]].ToString().Trim();
                if (!string.IsNullOrEmpty(s) && s != "-99") return s;
            }
        }
        return "";
    }

    private static double GetDbl(IDictionary<string, object> d, double fallback, params string[] keys)
    {
        for (int i = 0; i < keys.Length; i++)
        {
            if (d.ContainsKey(keys[i]) && d[keys[i]] != null)
            {
                try { return Convert.ToDouble(d[keys[i]]); } catch { }
            }
        }
        return fallback;
    }

    public static string PackAdmin1(string geoJsonPath, string outGzPath, double eps)
    {
        string raw = File.ReadAllText(geoJsonPath, Encoding.UTF8);
        JavaScriptSerializer ser = new JavaScriptSerializer { MaxJsonLength = 128 * 1024 * 1024 };
        Dictionary<string, object> root = ser.Deserialize<Dictionary<string, object>>(raw);
        ArrayList features = root["features"] as ArrayList;

        var regions = new List<Tuple<string, string, short[], List<List<Pt>>>>();
        int totalRings = 0;
        int totalVerts = 0;

        for (int f = 0; f < features.Count; f++)
        {
            Dictionary<string, object> feat = features[f] as Dictionary<string, object>;
            if (feat == null) continue;
            Dictionary<string, object> props = feat["properties"] as Dictionary<string, object>;
            Dictionary<string, object> geom = feat["geometry"] as Dictionary<string, object>;
            if (props == null || geom == null) continue;

            string iso2 = GetStr(props, "iso_a2", "ISO_A2").ToUpperInvariant();
            if (iso2.Length != 2 || iso2 == "AQ") continue;
            string name = GetStr(props, "name", "NAME", "name_en", "gn_name");
            if (string.IsNullOrEmpty(name)) continue;

            string gType = GetStr(geom, "type");
            ArrayList coords = geom["coordinates"] as ArrayList;
            if (coords == null) continue;

            List<List<Pt>> rings = new List<List<Pt>>();
            if (gType == "Polygon")
            {
                if (coords.Count > 0)
                {
                    List<Pt> r = ParseRing(coords[0]);
                    if (r.Count >= 3) rings.Add(SimplifyRing(r, eps));
                }
            }
            else if (gType == "MultiPolygon")
            {
                for (int p = 0; p < coords.Count; p++)
                {
                    ArrayList poly = coords[p] as ArrayList;
                    if (poly == null || poly.Count == 0) continue;
                    List<Pt> r = ParseRing(poly[0]);
                    if (r.Count < 3) continue;
                    if (coords.Count > 6 && RingAreaAbs(r) < 0.005) continue;
                    rings.Add(SimplifyRing(r, eps));
                }
                if (rings.Count == 0 && coords.Count > 0)
                {
                    ArrayList poly0 = coords[0] as ArrayList;
                    if (poly0 != null && poly0.Count > 0)
                    {
                        List<Pt> r0 = ParseRing(poly0[0]);
                        if (r0.Count >= 3) rings.Add(SimplifyRing(r0, eps));
                    }
                }
            }
            if (rings.Count == 0) continue;

            double minLon = 180, maxLon = -180, minLat = 90, maxLat = -90;
            for (int ri = 0; ri < rings.Count; ri++)
            {
                List<Pt> r = rings[ri];
                for (int vi = 0; vi < r.Count; vi++)
                {
                    if (r[vi].X < minLon) minLon = r[vi].X;
                    if (r[vi].X > maxLon) maxLon = r[vi].X;
                    if (r[vi].Y < minLat) minLat = r[vi].Y;
                    if (r[vi].Y > maxLat) maxLat = r[vi].Y;
                }
            }

            double lblLon = GetDbl(props, (minLon + maxLon) * 0.5, "longitude", "LABEL_X");
            double lblLat = GetDbl(props, (minLat + maxLat) * 0.5, "latitude", "LABEL_Y");
            if (Math.Abs(lblLon) < 0.001 && Math.Abs(lblLat) < 0.001)
            {
                lblLon = (minLon + maxLon) * 0.5;
                lblLat = (minLat + maxLat) * 0.5;
            }

            short[] meta = new short[]
            {
                (short)Math.Round(Math.Max(-180, Math.Min(180, lblLon)) * 100.0),
                (short)Math.Round(Math.Max(-85, Math.Min(85, lblLat)) * 100.0),
                (short)Math.Round(Math.Max(-180, Math.Min(180, minLon)) * 100.0),
                (short)Math.Round(Math.Max(-180, Math.Min(180, maxLon)) * 100.0),
                (short)Math.Round(Math.Max(-85, Math.Min(85, minLat)) * 100.0),
                (short)Math.Round(Math.Max(-85, Math.Min(85, maxLat)) * 100.0)
            };

            totalRings += rings.Count;
            for (int ri = 0; ri < rings.Count; ri++) totalVerts += rings[ri].Count;
            regions.Add(Tuple.Create(iso2, name, meta, rings));
        }

        string outDir = Path.GetDirectoryName(outGzPath);
        if (!string.IsNullOrEmpty(outDir) && !Directory.Exists(outDir)) Directory.CreateDirectory(outDir);

        using (FileStream fs = new FileStream(outGzPath, FileMode.Create, FileAccess.Write, FileShare.None))
        using (GZipStream gz = new GZipStream(fs, CompressionLevel.Optimal))
        using (BinaryWriter bw = new BinaryWriter(gz, Encoding.UTF8))
        {
            bw.Write(Encoding.ASCII.GetBytes("WSPADM01"));
            bw.Write((ushort)regions.Count);
            for (int i = 0; i < regions.Count; i++)
            {
                var reg = regions[i];
                byte[] isoB = Encoding.UTF8.GetBytes(reg.Item1);
                byte[] nmB = Encoding.UTF8.GetBytes(reg.Item2);
                bw.Write((byte)Math.Min(255, isoB.Length));
                bw.Write(isoB, 0, Math.Min(255, isoB.Length));
                bw.Write((byte)Math.Min(255, nmB.Length));
                bw.Write(nmB, 0, Math.Min(255, nmB.Length));
                for (int m = 0; m < 6; m++) bw.Write(reg.Item3[m]);

                List<List<Pt>> rings = reg.Item4;
                bw.Write((ushort)rings.Count);
                for (int ri = 0; ri < rings.Count; ri++)
                {
                    List<Pt> r = rings[ri];
                    bw.Write((ushort)r.Count);
                    for (int vi = 0; vi < r.Count; vi++)
                    {
                        bw.Write((short)Math.Round(r[vi].X * 100.0));
                        bw.Write((short)Math.Round(r[vi].Y * 100.0));
                    }
                }
            }
        }

        long bytes = new FileInfo(outGzPath).Length;
        return string.Format("Admin-1 Packed {0:N0} states/provinces/prefectures, {1:N0} rings, {2:N0} vertices -> {3} ({4:N0} bytes gzipped)",
            regions.Count, totalRings, totalVerts, outGzPath, bytes);
    }

    public static string PackCities(string geoJsonPath, string outBinPath)
    {
        string raw = File.ReadAllText(geoJsonPath, Encoding.UTF8);
        JavaScriptSerializer ser = new JavaScriptSerializer { MaxJsonLength = 32 * 1024 * 1024 };
        Dictionary<string, object> root = ser.Deserialize<Dictionary<string, object>>(raw);
        ArrayList features = root["features"] as ArrayList;

        var cities = new List<Tuple<string, string, string, short, short, byte, byte>>();
        for (int f = 0; f < features.Count; f++)
        {
            Dictionary<string, object> feat = features[f] as Dictionary<string, object>;
            if (feat == null) continue;
            Dictionary<string, object> props = feat["properties"] as Dictionary<string, object>;
            Dictionary<string, object> geom = feat["geometry"] as Dictionary<string, object>;
            if (props == null || geom == null) continue;

            ArrayList coords = geom["coordinates"] as ArrayList;
            if (coords == null || coords.Count < 2) continue;

            string iso2 = GetStr(props, "iso_a2", "ISO_A2").ToUpperInvariant();
            string name = GetStr(props, "name", "NAME", "nameascii");
            string adm1 = GetStr(props, "adm1name", "ADM1NAME");
            if (iso2.Length != 2 || string.IsNullOrEmpty(name)) continue;

            double lon = Math.Max(-180.0, Math.Min(180.0, Convert.ToDouble(coords[0])));
            double lat = Math.Max(-85.0, Math.Min(85.0, Convert.ToDouble(coords[1])));
            int scaleRank = (int)Math.Round(GetDbl(props, 8.0, "scalerank", "SCALERANK"));
            if (scaleRank < 0) scaleRank = 0;
            if (scaleRank > 10) scaleRank = 10;
            int adm0Cap = (int)Math.Round(GetDbl(props, 0.0, "adm0cap", "ADM0CAP"));
            byte isCap = (byte)(adm0Cap > 0 ? 1 : 0);

            cities.Add(Tuple.Create(
                iso2, name, adm1,
                (short)Math.Round(lon * 100.0),
                (short)Math.Round(lat * 100.0),
                (byte)scaleRank,
                isCap));
        }

        // Sort capitals & major cities first so LOD drawing renders highest-priority cities first
        cities.Sort(delegate(
            Tuple<string, string, string, short, short, byte, byte> a,
            Tuple<string, string, string, short, short, byte, byte> b)
        {
            int c = b.Item7.CompareTo(a.Item7);
            if (c != 0) return c;
            return a.Item6.CompareTo(b.Item6);
        });

        string outDir = Path.GetDirectoryName(outBinPath);
        if (!string.IsNullOrEmpty(outDir) && !Directory.Exists(outDir)) Directory.CreateDirectory(outDir);

        using (FileStream fs = new FileStream(outBinPath, FileMode.Create, FileAccess.Write, FileShare.None))
        using (BinaryWriter bw = new BinaryWriter(fs, Encoding.UTF8))
        {
            bw.Write(Encoding.ASCII.GetBytes("WSPCTN01"));
            bw.Write((ushort)cities.Count);
            for (int i = 0; i < cities.Count; i++)
            {
                var c = cities[i];
                byte[] isoB = Encoding.UTF8.GetBytes(c.Item1);
                byte[] nmB = Encoding.UTF8.GetBytes(c.Item2);
                byte[] a1B = Encoding.UTF8.GetBytes(c.Item3);
                bw.Write((byte)Math.Min(255, isoB.Length));
                bw.Write(isoB, 0, Math.Min(255, isoB.Length));
                bw.Write((byte)Math.Min(255, nmB.Length));
                bw.Write(nmB, 0, Math.Min(255, nmB.Length));
                bw.Write((byte)Math.Min(255, a1B.Length));
                bw.Write(a1B, 0, Math.Min(255, a1B.Length));
                bw.Write(c.Item4);
                bw.Write(c.Item5);
                bw.Write(c.Item6);
                bw.Write(c.Item7);
            }
        }

        long bytes = new FileInfo(outBinPath).Length;
        return string.Format("Cities Packed {0:N0} world cities -> {1} ({2:N0} bytes)", cities.Count, outBinPath, bytes);
    }
}
"@

Add-Type -TypeDefinition $csCode -ReferencedAssemblies "System.Web.Extensions"
if (-not [string]::IsNullOrWhiteSpace($Admin1GeoJson) -and (Test-Path $Admin1GeoJson)) {
    Write-Host ("[+] " + [Admin1AndCitiesPacker]::PackAdmin1($Admin1GeoJson, $OutAdmin1BinGz, $SimplifyEpsilonDeg)) -ForegroundColor Green
}
if (-not [string]::IsNullOrWhiteSpace($CitiesGeoJson) -and (Test-Path $CitiesGeoJson)) {
    Write-Host ("[+] " + [Admin1AndCitiesPacker]::PackCities($CitiesGeoJson, $OutCitiesBin)) -ForegroundColor Green
}
