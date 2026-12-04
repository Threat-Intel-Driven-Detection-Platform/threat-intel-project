#!/usr/bin/env python3
"""
make_demo_pcap.py
Builds a synthetic PCAP from IOCs exported from the platform (iocs.csv).
  - each IP IOC            -> full TCP handshake  victim -> IP:443
  - each URL IOC           -> hostname is extracted:
                                hostname is an IP -> full TCP handshake
                                hostname is a name -> one DNS query for it
Nothing is sent on the network. Packet times start at the time you run it.

iocs.csv columns: indicator,type,source[,first_seen]   (type = ip | url | hash)

Usage:
  python3 make_demo_pcap.py --iocs iocs.csv --out ioc_test.pcap
  python3 make_demo_pcap.py --iocs iocs.csv --out ioc_test.pcap --allowlist allowlist.txt --sample 10
"""
import argparse
import csv
import ipaddress
import random
import time
from urllib.parse import urlsplit

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, wrpcap

VMAC = "02:00:00:00:00:01"  # victim (fixed, locally administered)
SMAC = "02:00:00:00:00:02"  # sensor/gateway (fixed, locally administered)


def refang(value):
    v = value.strip()
    for a, b in (("hxxp", "http"), ("[.]", "."), ("(.)", "."), ("[:]", ":")):
        v = v.replace(a, b)
    return v


def host_from_url(url):
    u = refang(url)
    if "://" not in u:
        u = "http://" + u
    try:
        host = urlsplit(u).hostname
    except ValueError:
        return None
    return host.rstrip(".") if host else None


def as_ipv4(value):
    try:
        return str(ipaddress.IPv4Address(value.strip()))
    except ValueError:
        return None


def load_allowlist(path):
    if not path:
        return set()
    with open(path, encoding="utf-8") as f:
        return {l.strip().lower().rstrip(".") for l in f if l.strip() and not l.startswith("#")}


def allowlisted(host, allow):
    return any(host == a or host.endswith("." + a) for a in allow)


def handshake(victim, dst, sport, dport=443):
    return [
        Ether(src=VMAC, dst=SMAC) / IP(src=victim, dst=dst) / TCP(sport=sport, dport=dport, flags="S", seq=1000),
        Ether(src=SMAC, dst=VMAC) / IP(src=dst, dst=victim) / TCP(sport=dport, dport=sport, flags="SA", seq=5000, ack=1001),
        Ether(src=VMAC, dst=SMAC) / IP(src=victim, dst=dst) / TCP(sport=sport, dport=dport, flags="A", seq=1001, ack=5001),
    ]


def main():
    ap = argparse.ArgumentParser(description="Build a demo PCAP from platform IOCs (offline, nothing is sent).")
    ap.add_argument("--iocs", required=True, help="CSV exported from the platform: indicator,type,source[,first_seen]")
    ap.add_argument("--out", required=True, help="output PCAP path")
    ap.add_argument("--allowlist", help="one domain/IP per line; these are skipped")
    ap.add_argument("--sample", type=int, default=10, help="how many IPs and how many URLs to use (default 10 each)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--victim", default="10.10.10.50")
    ap.add_argument("--dns-server", default="10.10.10.1")
    args = ap.parse_args()

    allow = load_allowlist(args.allowlist)
    ips, hosts = [], []
    skipped = {"invalid": 0, "allowlisted": 0, "hash (not network)": 0, "ipv6 (not supported here)": 0}

    with open(args.iocs, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))

    for r in rows:
        kind = (r.get("type") or "").strip().lower()
        val = (r.get("indicator") or "").strip()
        if kind == "hash":
            skipped["hash (not network)"] += 1
            continue
        if kind == "ip":
            ip = as_ipv4(refang(val))
            if not ip:
                skipped["ipv6 (not supported here)" if ":" in val else "invalid"] += 1
            elif allowlisted(ip, allow):
                skipped["allowlisted"] += 1
            else:
                ips.append(ip)
        elif kind == "url":
            host = host_from_url(val)
            if not host:
                skipped["invalid"] += 1
            elif allowlisted(host, allow):
                skipped["allowlisted"] += 1
            elif as_ipv4(host):
                ips.append(host)
            elif ":" in host:
                skipped["ipv6 (not supported here)"] += 1
            else:
                hosts.append(host)
        else:
            skipped["invalid"] += 1

    ips = sorted(set(ips))
    hosts = sorted(set(hosts))
    rnd = random.Random(args.seed)
    ips = rnd.sample(ips, min(args.sample, len(ips)))
    hosts = rnd.sample(hosts, min(args.sample, len(hosts)))

    pkts = []
    for i, ip in enumerate(ips):
        pkts += handshake(args.victim, ip, 40000 + i)
    for i, h in enumerate(hosts):
        pkts.append(Ether(src=VMAC, dst=SMAC) / IP(src=args.victim, dst=args.dns_server)
                    / UDP(sport=50000 + i, dport=53) / DNS(id=i, rd=1, qd=DNSQR(qname=h)))

    t = time.time()
    for p in pkts:
        p.time = t
        t += 0.05

    if not pkts:
        raise SystemExit("No usable IOCs found. Check the CSV columns: indicator,type,source")
    wrpcap(args.out, pkts)

    print(f"IPs used     : {len(ips)}  -> {', '.join(ips)}")
    print(f"Domains used : {len(hosts)}  -> {', '.join(hosts)}")
    print(f"Skipped      : {skipped}")
    print(f"Wrote {len(pkts)} packets to {args.out}")


if __name__ == "__main__":
    main()
