#!/usr/bin/env python3
import sys, os, re, csv, time
import ipaddress
from collections import Counter
import subprocess, re
# Optional libs
try:
    import geoip2.database
    GEOIP_AVAILABLE = True
except Exception:
    GEOIP_AVAILABLE = False

# ipwhois for ASN
try:
    from ipwhois import IPWhois
    IPWHOIS_AVAILABLE = True
except Exception:
    IPWHOIS_AVAILABLE = False

# Config
TOP_N = 20
GEOIP_DB = "GeoLite2-City.mmdb"  # change if your db filename differs
OUTPUT_CSV = "triage_report.csv"
BLOCKLIST_SCRIPT = "blocklist_iptables.sh"
ASN_LOOKUP_ENABLED = True if IPWHOIS_AVAILABLE else False
ASN_CACHE = {}  # in-memory cache for lookups
ASN_LOOKUP_SLEEP = 0.5  # small sleep to be polite (adjust as needed)

# Regexes
ipv4_re = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
ipv6_re = re.compile(r"\b(?:[0-9A-Fa-f]{1,4}:){2,}[0-9A-Fa-f:]{0,}\b")
from_host_re = re.compile(r"from\s+([0-9A-Fa-f\.\:]+|\[[0-9A-Fa-f:\.]+\])", re.IGNORECASE)

def extract_ips_from_line(line):
    line = str(line)
    candidates = set()
    candidates.update(ipv4_re.findall(line))
    candidates.update(ipv6_re.findall(line))
    for m in from_host_re.findall(line):
        candidates.add(m.strip("[]"))
    valid = set()
    for c in candidates:
        try:
            ipaddress.ip_address(c)
            valid.add(c)
        except Exception:
            continue
    return valid

def classify_ip(ip):
    if ip.startswith("203.0.113.") or ip.startswith("198.51.100.") or ip.startswith("192.0.2."):
        return "Public (Test Range)"
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_reserved:
            return "Private/Reserved"
        return "Public"
    except Exception:
        return "Invalid"

def risk_level(ip_type, hits):
    if hits >= 3:
        return "High"
    if ip_type.startswith("Public") and hits > 1:
        return "Medium"
    return "Low"

def geo_lookup_map(ips):
    geo = {}
    if not GEOIP_AVAILABLE or not os.path.exists(GEOIP_DB):
        for ip in ips:
            geo[ip] = {"location": "GeoDB missing"}
        return geo
    try:
        reader = geoip2.database.Reader(GEOIP_DB)
    except Exception:
        for ip in ips:
            geo[ip] = {"location": "GeoDB error"}
        return geo
    for ip in ips:
        try:
            r = reader.city(ip)
            country = r.country.name or ""
            city = r.city.name or ""
            loc = ", ".join(x for x in (country, city) if x)
            geo[ip] = {"location": loc if loc else "Unknown"}
        except Exception:
            geo[ip] = {"location": "Unknown"}
    try:
        reader.close()
    except Exception:
        pass
    return geo

def asn_lookup(ip):
    """Return (asn, asn_org) or (None, None) on failure. Uses in-memory cache."""
    if not ASN_LOOKUP_ENABLED:
        return (None, None)
    if ip in ASN_CACHE:
        return ASN_CACHE[ip]
    try:
        obj = IPWhois(ip)
        # Use RDAP lookup (more consistent); fallback handled by ipwhois
        res = obj.lookup_rdap(asn_methods=["whois", "http"], timeout=10)
        asn = res.get("asn")
        asn_org = res.get("asn_description") or res.get("network", {}).get("name")
        if asn and isinstance(asn, int):
            asn = f"AS{asn}"
        if not asn and res.get("asn_cidr"):
            asn = res.get("asn_cidr")
        ASN_CACHE[ip] = (asn, asn_org)
        # be polite to lookups
        time.sleep(ASN_LOOKUP_SLEEP)
        return ASN_CACHE[ip]
    except Exception:
        ASN_CACHE[ip] = (None, None)
        return (None, None)

def whois_parse_fallback(ip):
    """Return (asn, asn_org, abuse_contact) from raw whois text if ASN missing."""
    try:
        out = subprocess.check_output(['whois', ip], text=True, stderr=subprocess.DEVNULL)
    except Exception:
        return (None, None, None)

    netname = None
    descr = None
    abuse = None
    # common RIPE/ARIN fields: netname, descr, org-name, abuse-mailbox, etc.
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        low = line.lower()
        if low.startswith('netname:') and not netname:
            netname = line.split(':',1)[1].strip()
        elif low.startswith('descr:') and not descr:
            descr = line.split(':',1)[1].strip()
        elif 'abuse' in low and ('@' in line):
            # catch abuse mailbox lines
            m = re.search(r'([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})', line)
            if m:
                abuse = m.group(1)
    asn = None
    asn_org = None
    # prefer netname then descr for org name
    if netname:
        asn_org = netname
    elif descr:
        asn_org = descr
    return (asn, asn_org, abuse)


def main():
    fname = sys.argv[1] if len(sys.argv) > 1 else "sample_logs.csv"
    if not os.path.exists(fname):
        print(f"Error: file '{fname}' not found.")
        sys.exit(1)

    with open(fname, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()

    all_ips = []
    for line in lines:
        found = extract_ips_from_line(line)
        if found:
            all_ips.extend(found)

    if not all_ips:
        print("No IPs found in log file.")
        # write empty csv headers
        with open(OUTPUT_CSV, "w", newline="") as csvf:
            writer = csv.DictWriter(csvf, fieldnames=["ip","hits","type","risk","location","asn","asn_org"])
            writer.writeheader()
        print("Wrote empty report:", OUTPUT_CSV)
        return

    counts = Counter(all_ips)
    unique_ips = list(counts.keys())

    # GeoIP enrichment
    geo = geo_lookup_map(unique_ips)

    report_rows = []
    for ip, hits in counts.most_common():
        ip_type = classify_ip(ip)
        risk = risk_level(ip_type, hits)
        loc = geo.get(ip, {}).get("location", "")
        asn, asn_org = (None, None)
        # Only do ASN for Public-like addresses (skip Private/Reserved)
        if ip_type.startswith("Public") and ASN_LOOKUP_ENABLED:
            asn, asn_org = asn_lookup(ip)
        report_rows.append({
            "ip": ip,
            "hits": hits,
            "type": ip_type,
            "risk": risk,
            "location": loc,
            "asn": asn or "",
            "asn_org": asn_org or ""
        })

    # Print summary
    print("\n=== INCIDENT SUMMARY ===")
    print(f"Total log entries: {len(lines)}")
    print(f"Total unique IPs: {len(unique_ips)}\n")
    print("Top suspicious IPs:")
    for r in report_rows[:TOP_N]:
        print(f"{r['ip']} - {r['hits']} hits - {r['type']} - Risk: {r['risk']} - {r['location']} - {r['asn']} - {r['asn_org']}")

    # Save CSV
    with open(OUTPUT_CSV, "w", newline="") as csvf:
        writer = csv.DictWriter(csvf, fieldnames=["ip","hits","type","risk","location","asn","asn_org"])
        writer.writeheader()
        for r in report_rows:
            writer.writerow(r)
    print(f"\nReport saved to {OUTPUT_CSV}")

    # Create iptables blocklist script for High public IPs
    with open(BLOCKLIST_SCRIPT, "w") as fh:
        fh.write("#!/bin/bash\n")
        fh.write("# Generated blocklist for High-risk public IPs\n")
        for r in report_rows:
            if r["risk"] == "High" and r["type"].startswith("Public"):
                fh.write(f"sudo iptables -I INPUT -s {r['ip']} -j DROP\n")
    os.chmod(BLOCKLIST_SCRIPT, 0o750)
    print(f"Blocklist script written to {BLOCKLIST_SCRIPT} (dry-run — review before executing)")

if __name__ == "__main__":
    main()
