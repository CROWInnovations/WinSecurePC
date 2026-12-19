<#
.SYNOPSIS
  Converts Public Domain (CC0) Natural Earth 1:50m Admin-0 Countries GeoJSON
  into WinSecurePC's compact offline binary vector atlas (data\world-countries.bin, WSPMAP01).
  License: Natural Earth data is in the Public Domain (CC0) — 100% compatible with GitHub open-source licenses.
#>
param(
    [string]$InputGeoJson = "",
    [string]$OutputBin = "C:\CODEX\WinSecurePC\data\world-countries.bin",
    [double]$SimplifyEpsilonDeg = 0.055
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($InputGeoJson)) {
    $tempGeo = Join-Path $env:TEMP "ne_50m_admin_0_countries.geojson"
    if (-not (Test-Path $tempGeo)) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Write-Host "[*] Downloading Natural Earth 1:50m Countries (Public Domain / CC0)..." -ForegroundColor Cyan
        Invoke-WebRequest -Uri "https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_50m_admin_0_countries.geojson" -OutFile $tempGeo -UseBasicParsing
    }
    $InputGeoJson = $tempGeo
}

if (-not (Test-Path $InputGeoJson)) {
    throw "Input GeoJSON not found: $InputGeoJson"
}

Add-Type -AssemblyName System.Web.Extensions

$csCode = @"
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;

public static class NaturalEarthPacker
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
            if (d > maxD)
            {
                maxD = d;
                idx = i;
            }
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
        {
            if (keep[i]) outPts.Add(ring[i]);
        }
        return outPts.Count >= 4 ? outPts : ring;
    }

    private static double RingAreaAbs(List<Pt> ring)
    {
        double sum = 0.0;
        for (int i = 0; i < ring.Count - 1; i++)
        {
            sum += (ring[i].X * ring[i + 1].Y) - (ring[i + 1].X * ring[i].Y);
        }
        return Math.Abs(sum) * 0.5;
    }

    private static string ResolveIso2(IDictionary<string, object> props)
    {
        string[] keys = new string[] { "ISO_A2", "ISO_A2_EH", "WB_A2", "POSTAL" };
        for (int i = 0; i < keys.Length; i++)
        {
            if (props.ContainsKey(keys[i]) && props[keys[i]] != null)
            {
                string v = props[keys[i]].ToString().Trim().ToUpperInvariant();
                if (v.Length == 2 && v != "-9" && v != "--" && char.IsLetter(v[0]) && char.IsLetter(v[1]))
                {
                    return v;
                }
            }
        }
        string name = props.ContainsKey("NAME") && props["NAME"] != null ? props["NAME"].ToString().Trim() : "";
        if (name.IndexOf("Taiwan", StringComparison.OrdinalIgnoreCase) >= 0) return "TW";
        if (name.IndexOf("France", StringComparison.OrdinalIgnoreCase) >= 0) return "FR";
        if (name.IndexOf("Norway", StringComparison.OrdinalIgnoreCase) >= 0) return "NO";
        if (name.IndexOf("Kosovo", StringComparison.OrdinalIgnoreCase) >= 0) return "XK";
        if (name.IndexOf("Somaliland", StringComparison.OrdinalIgnoreCase) >= 0) return "SO";
        return "";
    }

    private static List<Pt> ParseRingCoords(object ringObj)
    {
        ArrayList arr = ringObj as ArrayList;
        List<Pt> pts = new List<Pt>();
        if (arr == null) return pts;
        for (int i = 0; i < arr.Count; i++)
        {
            ArrayList pair = arr[i] as ArrayList;
            if (pair == null || pair.Count < 2) continue;
            double lon = Convert.ToDouble(pair[0]);
            double lat = Convert.ToDouble(pair[1]);
            if (lon < -180.0) lon = -180.0;
            if (lon > 180.0) lon = 180.0;
            if (lat < -85.0) lat = -85.0;
            if (lat > 85.0) lat = 85.0;
            pts.Add(new Pt { X = lon, Y = lat });
        }
        return pts;
    }

    public static string Pack(string geoJsonPath, string outBinPath, double eps)
    {
        string raw = File.ReadAllText(geoJsonPath, Encoding.UTF8);
        JavaScriptSerializer ser = new JavaScriptSerializer { MaxJsonLength = 64 * 1024 * 1024 };
        Dictionary<string, object> root = ser.Deserialize<Dictionary<string, object>>(raw);
        ArrayList features = root["features"] as ArrayList;

        var countries = new List<Tuple<string, string, double, double, List<List<Pt>>>>();
        int totalRings = 0;
        int totalVerts = 0;

        for (int f = 0; f < features.Count; f++)
        {
            Dictionary<string, object> feat = features[f] as Dictionary<string, object>;
            if (feat == null) continue;
            Dictionary<string, object> props = feat["properties"] as Dictionary<string, object>;
            Dictionary<string, object> geom = feat["geometry"] as Dictionary<string, object>;
            if (props == null || geom == null) continue;

            string iso2 = ResolveIso2(props);
            if (string.IsNullOrEmpty(iso2) || iso2 == "AQ") continue; // Skip Antarctica for cleaner populated world framing

            string name = props.ContainsKey("NAME") && props["NAME"] != null ? props["NAME"].ToString().Trim() : iso2;
            double lblX = props.ContainsKey("LABEL_X") && props["LABEL_X"] != null ? Convert.ToDouble(props["LABEL_X"]) : 0.0;
            double lblY = props.ContainsKey("LABEL_Y") && props["LABEL_Y"] != null ? Convert.ToDouble(props["LABEL_Y"]) : 0.0;

            string gType = geom.ContainsKey("type") && geom["type"] != null ? geom["type"].ToString() : "";
            ArrayList coords = geom["coordinates"] as ArrayList;
            if (coords == null) continue;

            List<List<Pt>> rings = new List<List<Pt>>();
            if (gType == "Polygon")
            {
                if (coords.Count > 0)
                {
                    List<Pt> r = ParseRingCoords(coords[0]);
                    if (r.Count >= 3) rings.Add(SimplifyRing(r, eps));
                }
            }
            else if (gType == "MultiPolygon")
            {
                for (int p = 0; p < coords.Count; p++)
                {
                    ArrayList poly = coords[p] as ArrayList;
                    if (poly == null || poly.Count == 0) continue;
                    List<Pt> r = ParseRingCoords(poly[0]);
                    if (r.Count < 3) continue;
                    // Keep all rings for small island nations; filter microscopic <0.004 deg^2 specks only when country already has major rings
                    double area = RingAreaAbs(r);
                    if (coords.Count > 12 && area < 0.008) continue;
                    rings.Add(SimplifyRing(r, eps));
                }
                if (rings.Count == 0 && coords.Count > 0)
                {
                    ArrayList poly0 = coords[0] as ArrayList;
                    if (poly0 != null && poly0.Count > 0)
                    {
                        List<Pt> r0 = ParseRingCoords(poly0[0]);
                        if (r0.Count >= 3) rings.Add(r0);
                    }
                }
            }

            if (rings.Count == 0) continue;
            totalRings += rings.Count;
            for (int ri = 0; ri < rings.Count; ri++) totalVerts += rings[ri].Count;
            countries.Add(Tuple.Create(iso2, name, lblX, lblY, rings));
        }

        string outDir = Path.GetDirectoryName(outBinPath);
        if (!string.IsNullOrEmpty(outDir) && !Directory.Exists(outDir)) Directory.CreateDirectory(outDir);

        using (FileStream fs = new FileStream(outBinPath, FileMode.Create, FileAccess.Write, FileShare.None))
        using (BinaryWriter bw = new BinaryWriter(fs, Encoding.UTF8))
        {
            bw.Write(Encoding.ASCII.GetBytes("WSPMAP01"));
            bw.Write((ushort)countries.Count);
            for (int c = 0; c < countries.Count; c++)
            {
                var item = countries[c];
                byte[] isoBytes = Encoding.UTF8.GetBytes(item.Item1);
                byte[] nameBytes = Encoding.UTF8.GetBytes(item.Item2);
                bw.Write((byte)Math.Min(255, isoBytes.Length));
                bw.Write(isoBytes, 0, Math.Min(255, isoBytes.Length));
                bw.Write((byte)Math.Min(255, nameBytes.Length));
                bw.Write(nameBytes, 0, Math.Min(255, nameBytes.Length));
                bw.Write((short)Math.Round(Math.Max(-180.0, Math.Min(180.0, item.Item3)) * 100.0));
                bw.Write((short)Math.Round(Math.Max(-85.0, Math.Min(85.0, item.Item4)) * 100.0));

                List<List<Pt>> rings = item.Item5;
                bw.Write((ushort)rings.Count);
                for (int ri = 0; ri < rings.Count; ri++)
                {
                    List<Pt> ring = rings[ri];
                    bw.Write((ushort)ring.Count);
                    for (int vi = 0; vi < ring.Count; vi++)
                    {
                        bw.Write((short)Math.Round(ring[vi].X * 100.0));
                        bw.Write((short)Math.Round(ring[vi].Y * 100.0));
                    }
                }
            }
        }

        long bytes = new FileInfo(outBinPath).Length;
        return string.Format("Packed {0} countries, {1} rings, {2} vertices -> {3} ({4:N0} bytes)",
            countries.Count, totalRings, totalVerts, outBinPath, bytes);
    }
}
"@

Add-Type -TypeDefinition $csCode -ReferencedAssemblies "System.Web.Extensions"
$summary = [NaturalEarthPacker]::Pack($InputGeoJson, $OutputBin, $SimplifyEpsilonDeg)
Write-Host "[+] $summary" -ForegroundColor Green
