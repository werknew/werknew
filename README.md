INSA Log Triage — README

    A small, beginner-friendly Blue‑Team log triage tool written in Python.
    It extracts IPv4/IPv6 addresses from log files, classifies them (Private / Public / Test‑Range), assigns a simple risk score, enriches with GeoIP and ASN/org info when available, and produces a CSV triage report plus an iptables blocklist script for high‑risk public IPs.

Features

    Parse arbitrary log files (SSH, web server logs, exported journal lines, etc.)

    Robust IP extraction (IPv4/IPv6, from <ip> patterns) and validation

    Classification: Private/Reserved, Public, Public (Test Range), Invalid

    Risk rules (default):

    High if hits ≥ 3

    Medium if Public and hits > 1

    Low otherwise

    GeoIP enrichment (optional) using MaxMind GeoLite2 City DB (GeoLite2-City.mmdb)

    ASN / organization enrichment using ipwhois (RDAP) and WHOIS fallback

Output:

    triage_report.csv — summary and enrichment columns

    blocklist_iptables.sh — iptables DROPs for High public IPs (dry-run; review before running)

    Graceful handling when optional libraries / DBs are missing

Quick start (tested on Kali Linux)

    Clone / copy files to a project folder, e.g. ~/.../insa_tool
    Your main script should be insa_logtriage_mvp.py.

Create & activate a Python virtual environment (recommended):

    python3 -m venv venv
    source venv/bin/activate


Install Python dependencies in the venv:

    pip install pandas geoip2 ipwhois
    # if you will use whois parsing, install the system whois client:
    sudo apt update && sudo apt install -y whois


    If you have trouble installing system-wide (PEP 668 / Kali), make sure you are inside the venv before running pip. If pip still complains, recreate the    venv or use --break-system-packages inside the venv only as a last resort.

(Optional) Download MaxMind GeoLite2 City database:

    Create a free MaxMind account and download GeoLite2 City (MMDB).

    Extract GeoLite2-City.mmdb and place it into ~/Desktop/insa_tool/ (or update GEOIP_DB in the script to match the filename).

Usage

Run against a sample log file (example fake_network.log included):

    source venv/bin/activate
    python3 insa_logtriage_mvp.py fake_network.log
    
Requirments

    geoip2>=5.0.0
    ipwhois>=1.1.0
    pandas>=2.1.0

