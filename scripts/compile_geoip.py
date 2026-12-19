#!/usr/bin/env python3
"""
WinSecurePC Offline GeoIP & Provider Binary Database Compiler.

Builds `data/geoip.bin` (`WSPGEO01` format) from either:
  1) Local RIR `delegated-*-extended-latest` files in `--raw-dir` (100% offline), or
  2) Official IANA/RIR delegation mirrors when `--fetch-rir` is explicitly passed.

Runtime executables (`WinSecurePC.exe` / `WinSecurePC.Service.exe`) read ONLY
`data/geoip.bin` and NEVER make network connections.
"""
import argparse
import hashlib
import ipaddress
import json
import math
import os
import struct
import sys
import time
import urllib.request

RIR_URLS = {
    "arin": "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
    "ripencc": "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
    "apnic": "https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest",
    "lacnic": "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
    "afrinic": "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
}

# Curated major global network / cloud / DNS provider prefixes for instant offline ASN/Org labeling.
PROVIDER_HINTS_V4 = [
    ("1.1.1.0/24", "Cloudflare DNS"),
    ("1.0.0.0/24", "Cloudflare DNS"),
    ("8.8.8.0/24", "Google Public DNS"),
    ("8.8.4.0/24", "Google Public DNS"),
    ("9.9.9.0/24", "Quad9 DNS"),
    ("149.112.112.0/24", "Quad9 DNS"),
    ("208.67.222.0/24", "Cisco OpenDNS"),
    ("208.67.220.0/24", "Cisco OpenDNS"),
    ("104.16.0.0/12", "Cloudflare CDN"),
    ("172.64.0.0/13", "Cloudflare CDN"),
    ("162.158.0.0/15", "Cloudflare Edge"),
    ("173.245.48.0/20", "Cloudflare Edge"),
    ("198.41.128.0/17", "Cloudflare Anycast"),
    ("13.64.0.0/11", "Microsoft Azure"),
    ("20.0.0.0/11", "Microsoft Corp"),
    ("20.33.0.0/16", "Microsoft Corp"),
    ("20.34.0.0/15", "Microsoft Corp"),
    ("20.36.0.0/14", "Microsoft Corp"),
    ("20.40.0.0/13", "Microsoft Corp"),
    ("20.48.0.0/12", "Microsoft Corp"),
    ("20.64.0.0/10", "Microsoft Corp"),
    ("20.128.0.0/16", "Microsoft Corp"),
    ("20.190.128.0/18", "Microsoft Entra ID"),
    ("40.64.0.0/10", "Microsoft Azure"),
    ("51.104.0.0/15", "Microsoft Azure"),
    ("52.96.0.0/12", "Microsoft 365"),
    ("52.112.0.0/14", "Microsoft Teams/365"),
    ("52.136.0.0/13", "Microsoft Azure"),
    ("52.160.0.0/11", "Microsoft Azure"),
    ("52.224.0.0/11", "Microsoft Azure"),
    ("131.253.0.0/16", "Microsoft Windows"),
    ("204.79.197.0/24", "Microsoft Edge/Bing"),
    ("140.82.112.0/20", "GitHub Inc"),
    ("185.199.108.0/22", "GitHub Pages/CDN"),
    ("192.30.252.0/22", "GitHub Inc"),
    ("34.64.0.0/10", "Google Cloud"),
    ("34.128.0.0/10", "Google Cloud"),
    ("35.184.0.0/13", "Google Cloud"),
    ("35.192.0.0/12", "Google Cloud"),
    ("35.208.0.0/12", "Google Cloud"),
    ("35.224.0.0/12", "Google Cloud"),
    ("35.240.0.0/13", "Google Cloud"),
    ("142.250.0.0/15", "Google LLC"),
    ("172.217.0.0/16", "Google LLC"),
    ("216.58.192.0/19", "Google LLC"),
    ("3.0.0.0/9", "Amazon AWS"),
    ("3.128.0.0/9", "Amazon AWS"),
    ("13.32.0.0/15", "Amazon CloudFront"),
    ("13.224.0.0/14", "Amazon CloudFront"),
    ("18.64.0.0/10", "Amazon CloudFront"),
    ("52.0.0.0/11", "Amazon AWS"),
    ("52.32.0.0/11", "Amazon AWS"),
    ("52.84.0.0/15", "Amazon CloudFront"),
    ("54.64.0.0/11", "Amazon AWS"),
    ("54.144.0.0/12", "Amazon AWS"),
    ("54.160.0.0/11", "Amazon AWS"),
    ("54.192.0.0/12", "Amazon CloudFront"),
    ("54.224.0.0/12", "Amazon AWS"),
    ("99.84.0.0/16", "Amazon CloudFront"),
    ("151.101.0.0/16", "Fastly CDN"),
    ("199.232.0.0/16", "Fastly CDN"),
    ("23.0.0.0/12", "Akamai CDN"),
    ("23.32.0.0/11", "Akamai CDN"),
    ("23.64.0.0/14", "Akamai CDN"),
    ("23.192.0.0/11", "Akamai CDN"),
    ("17.0.0.0/8", "Apple Inc"),
    ("160.79.104.0/23", "Anthropic PBC"),
    ("10.0.0.0/8", "Local LAN (RFC1918)"),
    ("172.16.0.0/12", "Local LAN (RFC1918)"),
    ("192.168.0.0/16", "Local LAN (RFC1918)"),
    ("127.0.0.0/8", "Loopback"),
    ("169.254.0.0/16", "Link-Local"),
    ("100.64.0.0/10", "Carrier-Grade NAT / Tailscale"),
]


def parse_rir_stream(lines, v4_raw, v6_raw):
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        if len(parts) < 7:
            continue
        _registry, cc, rtype, start, value, _date, status = parts[:7]
        if status not in ("allocated", "assigned"):
            continue
        cc = cc.strip().upper()
        if len(cc) != 2 or not cc.isalpha() or cc == "ZZ":
            continue
        if rtype == "ipv4":
            try:
                count = int(value)
                if count <= 0:
                    continue
                s_ip = int(ipaddress.IPv4Address(start))
                e_ip = s_ip + count - 1
                if e_ip > 0xFFFFFFFF:
                    e_ip = 0xFFFFFFFF
                v4_raw.append((s_ip, e_ip, cc))
            except Exception:
                continue
        elif rtype == "ipv6":
            try:
                plen = int(value)
                if plen <= 0 or plen > 128:
                    continue
                net = ipaddress.IPv6Network(f"{start}/{plen}", strict=False)
                s_hi = int(net.network_address) >> 64
                e_hi = int(net.broadcast_address) >> 64
                v6_raw.append((s_hi, e_hi, cc))
            except Exception:
                continue


def merge_intervals(raw):
    if not raw:
        return []
    raw.sort(key=lambda x: (x[0], x[1]))
    merged = []
    cur_s, cur_e, cur_cc = raw[0]
    for s, e, cc in raw[1:]:
        if s <= cur_e + 1 and cc == cur_cc:
            if e > cur_e:
                cur_e = e
        elif s <= cur_e:
            # Overlapping sub-allocation with a more specific country: split cleanly.
            if s > cur_s:
                merged.append((cur_s, s - 1, cur_cc))
            prev_end = cur_e
            prev_cc = cur_cc
            cur_s, cur_e, cur_cc = s, e, cc
            if prev_end > cur_e:
                # Keep tail for next iteration by appending only current if smaller,
                # or adopt the specific block and restore tail.
                merged.append((cur_s, cur_e, cur_cc))
                cur_s, cur_e, cur_cc = cur_e + 1, prev_end, prev_cc
        else:
            merged.append((cur_s, cur_e, cur_cc))
            cur_s, cur_e, cur_cc = s, e, cc
    merged.append((cur_s, cur_e, cur_cc))
    # Final pass to coalesce any newly adjacent same-CC ranges
    final = [merged[0]]
    for s, e, cc in merged[1:]:
        ps, pe, pcc = final[-1]
        if s <= pe + 1 and cc == pcc:
            final[-1] = (ps, max(pe, e), pcc)
        elif s > pe:
            final.append((s, e, cc))
    return final


def main():
    ap = argparse.ArgumentParser(description="Compile offline WinSecurePC geoip.bin database")
    ap.add_argument("--raw-dir", default=os.path.join(os.path.dirname(__file__), "..", "data", "raw"))
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "data", "geoip.bin"))
    ap.add_argument("--fetch-rir", action="store_true", help="Download RIR files into --raw-dir if missing")
    args = ap.parse_args()

    raw_dir = os.path.abspath(args.raw_dir)
    out_path = os.path.abspath(args.out)
    os.makedirs(raw_dir, exist_ok=True)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)

    v4_raw = []
    v6_raw = []

    for name, url in RIR_URLS.items():
        fpath = os.path.join(raw_dir, f"delegated-{name}-extended-latest")
        if not os.path.exists(fpath):
            if not args.fetch_rir:
                raise SystemExit(f"Missing offline RIR input file: {fpath} (run with --fetch-rir once to seed)")
            print(f"[*] Downloading {name.upper()} delegation table (HTTPS + 24 MiB supply-chain ceiling)...")
            if not url.startswith("https://"):
                raise SystemExit(f"Supply-chain gate blocked non-HTTPS RIR URL: {url}")
            req = urllib.request.Request(url, headers={"User-Agent": "WinSecurePC-OfflineBuilder/1.5"})
            max_rir_bytes = 24 * 1024 * 1024
            with urllib.request.urlopen(req, timeout=60) as r:
                data = r.read(max_rir_bytes + 1)
            if len(data) > max_rir_bytes or len(data) < 65536:
                raise SystemExit(f"Supply-chain gate rejected {name.upper()} payload size ({len(data)} bytes)")
            if b"<html" in data[:1024].lower() or b"<script" in data[:1024].lower() or b"\x00" in data:
                raise SystemExit(f"Supply-chain gate blocked non-RIR markup/binary payload from {name.upper()}")
            tmp_raw = fpath + ".tmp"
            with open(tmp_raw, "wb") as fh:
                fh.write(data)
            os.replace(tmp_raw, fpath)
        with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
            parse_rir_stream(fh, v4_raw, v6_raw)

    v4_merged = merge_intervals(v4_raw)
    v6_merged = merge_intervals(v6_raw)

    # Supply-Chain Reasoning & Anti-Poisoning Canary Gate before writing geoip.bin
    if len(v4_merged) < 50000 or len(v6_merged) < 20000:
        raise SystemExit(f"Supply-chain gate aborted build: insufficient intervals (v4={len(v4_merged)}, v6={len(v6_merged)})")

    cc_v4_hosts = {}
    total_v4_hosts = 0
    for s, e, cc in v4_merged:
        span = max(0, (e - s) + 1)
        cc_v4_hosts[cc] = cc_v4_hosts.get(cc, 0) + span
        total_v4_hosts += span
    for cc, span in cc_v4_hosts.items():
        if total_v4_hosts > 0 and (span / float(total_v4_hosts)) > 0.55:
            raise SystemExit(f"Supply-chain mass-shift anomaly: {cc} claims {(span * 100.0 / total_v4_hosts):.1f}% of global IPv4 space")

    def lookup_v4_cc(dotted):
        target = int(ipaddress.IPv4Address(dotted))
        lo, hi = 0, len(v4_merged) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            s, e, cc = v4_merged[mid]
            if target < s:
                hi = mid - 1
            elif target > e:
                lo = mid + 1
            else:
                return cc
        return ""

    blocked_ccs = {"CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY"}
    for safe_anchor in ("8.8.8.8", "140.82.114.4"):
        got_cc = lookup_v4_cc(safe_anchor)
        if not got_cc or got_cc in blocked_ccs:
            raise SystemExit(f"Supply-chain canary FAILED: safe anchor {safe_anchor} mapped to '{got_cc}'")
    for adv_ip, expected_cc in (("223.5.5.5", "CN"), ("77.88.8.8", "RU")):
        got_cc = lookup_v4_cc(adv_ip)
        if got_cc != expected_cc:
            raise SystemExit(f"Supply-chain canary FAILED: foreign anchor {adv_ip} expected {expected_cc}, got '{got_cc}'")

    hints = []
    for cidr, label in PROVIDER_HINTS_V4:
        net = ipaddress.IPv4Network(cidr, strict=False)
        hints.append((int(net.network_address), int(net.broadcast_address), label.encode("utf-8")[:48]))
    hints.sort(key=lambda x: (x[0], -(x[1] - x[0])))

    build_ts = int(time.time())
    tmp_out = out_path + ".tmp"
    with open(tmp_out, "wb") as out:
        out.write(b"WSPGEO01")
        out.write(struct.pack("<IIII", build_ts, len(v4_merged), len(v6_merged), len(hints)))
        for s, e, cc in v4_merged:
            out.write(struct.pack("<II2s", s, e, cc.encode("ascii")))
        for s, e, cc in v6_merged:
            out.write(struct.pack("<QQ2s", s, e, cc.encode("ascii")))
        for s, e, lbl in hints:
            out.write(struct.pack("<IIB", s, e, len(lbl)))
            out.write(lbl)
    os.replace(tmp_out, out_path)

    raw_bin = open(out_path, "rb").read()
    sha256 = hashlib.sha256(raw_bin).hexdigest()
    sha512 = hashlib.sha512(raw_bin).hexdigest()
    countries = sorted({cc for _, _, cc in v4_merged} | {cc for _, _, cc in v6_merged})
    manifest = {
        "format": "WSPGEO01",
        "built_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(build_ts)),
        "ipv4_intervals": len(v4_merged),
        "ipv6_intervals": len(v6_merged),
        "provider_hints": len(hints),
        "countries_count": len(countries),
        "size_bytes": os.path.getsize(out_path),
        "sha256": sha256,
        "sha512": sha512,
    }
    manifest_path = os.path.join(os.path.dirname(out_path), "geoip.manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as mf:
        json.dump(manifest, mf, indent=2)

    # Remove raw multi-MB text files after compiling unless KEEP_RIR_RAW=1 so repo stays lean & self-contained.
    if os.environ.get("KEEP_RIR_RAW") != "1":
        for name in RIR_URLS:
            p = os.path.join(raw_dir, f"delegated-{name}-extended-latest")
            if os.path.exists(p):
                os.remove(p)
        try:
            os.rmdir(raw_dir)
        except OSError:
            pass

    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
