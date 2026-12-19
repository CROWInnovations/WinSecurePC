<#
.SYNOPSIS
  Compiles free offline DB-IP City Lite CSV.GZ (CC BY 4.0) into WinSecurePC's
  ultra-compact offline binary IPv4 City/State/Lat/Lon database (data\geoip-city.bin.gz, WSPCTY01).
  License: IP Geolocation by DB-IP (https://db-ip.com), Creative Commons Attribution 4.0 (CC BY 4.0).
#>
param(
    [Parameter(Mandatory=$true)][string]$InputDbIpCsvGz,
    [string]$OutCityBinGz = "C:\CODEX\WinSecurePC\data\geoip-city.bin.gz"
)

$ErrorActionPreference = "Stop"

$csCode = @"
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Text;

public static class DbIpCityPacker
{
    private struct LocDef
    {
        public string Country;
        public string Region;
        public string City;
        public short Lat100;
        public short Lon100;
    }

    private struct RangeRow
    {
        public uint Start;
        public uint End;
        public int LocIdx;
    }

    private static bool TryParseIpv4UInt(string s, out uint val)
    {
        val = 0;
        if (string.IsNullOrEmpty(s) || s.IndexOf(':') >= 0) return false;
        IPAddress ip;
        if (!IPAddress.TryParse(s, out ip) || ip.AddressFamily != AddressFamily.InterNetwork) return false;
        byte[] b = ip.GetAddressBytes();
        val = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        return true;
    }

    private static List<string> ParseCsvLine(string line)
    {
        List<string> cols = new List<string>(8);
        StringBuilder sb = new StringBuilder(64);
        bool inQuotes = false;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (inQuotes)
            {
                if (c == '"')
                {
                    if (i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                    else inQuotes = false;
                }
                else sb.Append(c);
            }
            else
            {
                if (c == '"') inQuotes = true;
                else if (c == ',') { cols.Add(sb.ToString()); sb.Length = 0; }
                else sb.Append(c);
            }
        }
        cols.Add(sb.ToString());
        return cols;
    }

    public static string Compile(string csvGzPath, string outBinGzPath)
    {
        Dictionary<string, int> locMap = new Dictionary<string, int>(180000, StringComparer.Ordinal);
        List<LocDef> locs = new List<LocDef>(180000);
        List<RangeRow> ranges = new List<RangeRow>(2200000);

        int rawV4Count = 0;
        using (FileStream fs = new FileStream(csvGzPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        using (GZipStream gz = new GZipStream(fs, CompressionMode.Decompress))
        using (StreamReader sr = new StreamReader(gz, Encoding.UTF8, false, 65536))
        {
            string line;
            while ((line = sr.ReadLine()) != null)
            {
                if (line.Length < 10) continue;
                int firstComma = line.IndexOf(',');
                if (firstComma <= 0) continue;
                // DB-IP lists IPv4 rows first, then IPv6 rows (which contain ':') — stop as soon as IPv6 begins!
                if (line.IndexOf(':', 0, firstComma) >= 0) break;

                List<string> cols = ParseCsvLine(line);
                if (cols.Count < 8) continue;

                uint sIp, eIp;
                if (!TryParseIpv4UInt(cols[0], out sIp) || !TryParseIpv4UInt(cols[1], out eIp)) continue;
                rawV4Count++;

                string cc = (cols[3] ?? "").Trim().ToUpperInvariant();
                if (cc.Length != 2 || cc == "ZZ") continue;
                string region = (cols[4] ?? "").Trim();
                string city = (cols[5] ?? "").Trim();
                if (string.IsNullOrEmpty(city) && string.IsNullOrEmpty(region)) continue;

                double lat, lon;
                if (!double.TryParse(cols[6], NumberStyles.Float, CultureInfo.InvariantCulture, out lat)) continue;
                if (!double.TryParse(cols[7], NumberStyles.Float, CultureInfo.InvariantCulture, out lon)) continue;
                if (Math.Abs(lat) < 0.001 && Math.Abs(lon) < 0.001) continue;

                short lat100 = (short)Math.Round(Math.Max(-85.0, Math.Min(85.0, lat)) * 100.0);
                short lon100 = (short)Math.Round(Math.Max(-180.0, Math.Min(180.0, lon)) * 100.0);

                // Key by Country|Region|City so tiny sub-0.01 deg coordinate jitter coalesces cleanly
                string locKey = string.Concat(cc, "|", region, "|", city);
                int locIdx;
                if (!locMap.TryGetValue(locKey, out locIdx))
                {
                    locIdx = locs.Count;
                    locMap[locKey] = locIdx;
                    locs.Add(new LocDef
                    {
                        Country = cc,
                        Region = region,
                        City = city,
                        Lat100 = lat100,
                        Lon100 = lon100
                    });
                }

                // Coalesce contiguous IPv4 blocks pointing to the exact same City/Region
                if (ranges.Count > 0)
                {
                    RangeRow prev = ranges[ranges.Count - 1];
                    if (prev.LocIdx == locIdx && (ulong)prev.End + 1UL >= (ulong)sIp)
                    {
                        if (eIp > prev.End)
                        {
                            prev.End = eIp;
                            ranges[ranges.Count - 1] = prev;
                        }
                        continue;
                    }
                }

                ranges.Add(new RangeRow { Start = sIp, End = eIp, LocIdx = locIdx });
            }
        }

        string outDir = Path.GetDirectoryName(outBinGzPath);
        if (!string.IsNullOrEmpty(outDir) && !Directory.Exists(outDir)) Directory.CreateDirectory(outDir);

        using (FileStream fs = new FileStream(outBinGzPath, FileMode.Create, FileAccess.Write, FileShare.None))
        using (GZipStream gz = new GZipStream(fs, CompressionLevel.Optimal))
        using (BinaryWriter bw = new BinaryWriter(gz, Encoding.UTF8))
        {
            bw.Write(Encoding.ASCII.GetBytes("WSPCTY01"));
            bw.Write((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            bw.Write((uint)locs.Count);
            bw.Write((uint)ranges.Count);

            for (int i = 0; i < locs.Count; i++)
            {
                LocDef l = locs[i];
                byte[] ccB = Encoding.ASCII.GetBytes(l.Country);
                byte[] regB = Encoding.UTF8.GetBytes(l.Region);
                byte[] cityB = Encoding.UTF8.GetBytes(l.City);
                bw.Write(ccB[0]);
                bw.Write(ccB[1]);
                bw.Write((byte)Math.Min(120, regB.Length));
                bw.Write(regB, 0, Math.Min(120, regB.Length));
                bw.Write((byte)Math.Min(120, cityB.Length));
                bw.Write(cityB, 0, Math.Min(120, cityB.Length));
                bw.Write(l.Lat100);
                bw.Write(l.Lon100);
            }

            // Delta-encode Start/End gaps? Keep simple raw uint Start, uint End, uint LocIdx (GZip compresses sorted monotonic uints extremely tightly!)
            for (int i = 0; i < ranges.Count; i++)
            {
                RangeRow r = ranges[i];
                bw.Write(r.Start);
                bw.Write(r.End);
                bw.Write((uint)r.LocIdx);
            }
        }

        long outBytes = new FileInfo(outBinGzPath).Length;
        return string.Format("Compiled {0:N0} raw IPv4 -> {1:N0} coalesced ranges, {2:N0} unique cities -> {3} ({4:N0} bytes gzipped)",
            rawV4Count, ranges.Count, locs.Count, outBinGzPath, outBytes);
    }
}
"@

Add-Type -TypeDefinition $csCode
Write-Host ("[+] " + [DbIpCityPacker]::Compile($InputDbIpCsvGz, $OutCityBinGz)) -ForegroundColor Green
