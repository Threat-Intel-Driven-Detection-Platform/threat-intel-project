#!/usr/bin/env python3
"""
match_zeek_logs.py  (reference matcher - Python 3 standard library only)
Matches Zeek conn.log / dns.log against the platform IOCs and writes one JSON line
per match to ti_alerts.json (the file the Wazuh agent reads).

  conn.log : id.resp_h (or id.orig_h) == IOC IP           -> alert (seen_in=conn)
  dns.log  : query == IOC hostname (or a subdomain of it)  -> alert (seen_in=dns)
IOC hostnames come from the URL IOCs (hostname part). URL hosts that are IPs join the IP set.
Hashes are not matched here (they belong on the endpoint: Wazuh FIM + CDB list).

Zeek logs can be JSON (one object per line) or the default TSV format.

iocs.csv columns: indicator,type,source[,first_seen]   (type = ip | url | hash)

Usage:
  python3 match_zeek_logs.py --iocs iocs.csv --conn conn.log --dns dns.log --out ti_alerts.json
  python3 match_zeek_logs.py --iocs iocs.csv --conn conn.log --dns dns.log --allowlist allowlist.txt
"""
import argparse
import csv
import ipaddress
import json
from datetime import datetime, timezone
from urllib.parse import urlsplit

# ---- Explainable scoring (example weights - tune and document them) ----
SOURCE_WEIGHT = {"feodotracker": 45, "threatfox": 40, "urlhaus": 35, "otx": 25}
DEFAULT_SOURCE_WEIGHT = 20
TYPE_WEIGHT = {"ip_table": 30, "url_host_ip": 25, "url_host": 20}
HIGH, MEDIUM = 75, 50


def recency_weight(first_seen, now):
    if not first_seen:
        return 10, "age=unknown(10)"
    try:
        d = datetime.fromisoformat(first_seen.strip().replace("Z", "+00:00"))
    except ValueError:
        return 10, "age=unknown(10)"
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    days = (now - d).days
    w = 25 if days <= 30 else 15 if days <= 90 else 5 if days <= 180 else 0
    return w, f"age={days}d({w})"


def mitre_for(source):
    # URLhaus = malware distribution URLs -> Ingress Tool Transfer; C2 feeds -> Application Layer Protocol
    return "T1105" if source.startswith("urlhaus") else "T1071"


# ---- IOC loading ----
def refang(v):
    v = v.strip()
    for a, b in (("hxxp", "http"), ("[.]", "."), ("(.)", "."), ("[:]", ":")):
        v = v.replace(a, b)
    return v


def host_from_url(url):
    u = refang(url)
    if "://" not in u:
        u = "http://" + u
    try:
        h = urlsplit(u).hostname
    except ValueError:
        return None
    return h.rstrip(".") if h else None


def norm_ip(v):
    try:
        return str(ipaddress.ip_address(v.strip()))
    except ValueError:
        return None


def load_allowlist(path):
    if not path:
        return set()
    with open(path, encoding="utf-8") as f:
        return {l.strip().lower().rstrip(".") for l in f if l.strip() and not l.startswith("#")}


def allowlisted(value, allow):
    return any(value == a or value.endswith("." + a) for a in allow)


def load_iocs(path, allow):
    ips, hosts = {}, {}
    stats = {"ip": 0, "url_host": 0, "url_host_ip": 0, "hash_skipped": 0, "allowlisted": 0, "invalid": 0}
    with open(path, newline="", encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            kind = (r.get("type") or "").strip().lower()
            val = (r.get("indicator") or "").strip()
            meta = {"source": (r.get("source") or "unknown").strip().lower(),
                    "first_seen": (r.get("first_seen") or "").strip()}
            if kind == "hash":
                stats["hash_skipped"] += 1
                continue
            if kind == "ip":
                ip = norm_ip(refang(val))
                if not ip:
                    stats["invalid"] += 1
                elif allowlisted(ip, allow):
                    stats["allowlisted"] += 1
                else:
                    ips.setdefault(ip, dict(meta, origin="ip_table", original=val))
                    stats["ip"] += 1
            elif kind == "url":
                h = host_from_url(val)
                if not h:
                    stats["invalid"] += 1
                elif allowlisted(h, allow):
                    stats["allowlisted"] += 1
                elif norm_ip(h):
                    ips.setdefault(norm_ip(h), dict(meta, origin="url_host_ip", original=val))
                    stats["url_host_ip"] += 1
                else:
                    hosts.setdefault(h, dict(meta, origin="url_host", original=val))
                    stats["url_host"] += 1
            else:
                stats["invalid"] += 1
    return ips, hosts, stats


# ---- Zeek log reading (JSON or TSV) ----
def read_zeek_log(path):
    fields = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            if line.startswith("{"):
                yield json.loads(line)
            elif line.startswith("#fields"):
                fields = line.split("\t")[1:]
            elif line.startswith("#"):
                continue
            elif fields:
                vals = line.split("\t")
                yield {k: (None if v in ("-", "(empty)") else v) for k, v in zip(fields, vals)}


def ts_to_iso(ts):
    if ts is None:
        return ""
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        return str(ts)


def match_host(query, hosts):
    q = (query or "").lower().rstrip(".")
    if q in hosts:
        return q
    for h in hosts:
        if q.endswith("." + h):
            return h
    return None


def build_alert(ioc, ioc_type, meta, seen_in, direction, victim, remote_port, uid, ts, now):
    sw = SOURCE_WEIGHT.get(meta["source"], DEFAULT_SOURCE_WEIGHT)
    tw = TYPE_WEIGHT[meta["origin"]]
    aw, age_txt = recency_weight(meta["first_seen"], now)
    score = min(100, sw + tw + aw)
    severity = "high" if score >= HIGH else "medium" if score >= MEDIUM else "low"
    return {
        "ti_event": "ioc_match",
        "ioc": ioc,
        "ioc_type": ioc_type,
        "ioc_origin": meta["origin"],
        "ioc_original": meta["original"],
        "ioc_source": meta["source"],
        "ioc_first_seen": meta["first_seen"] or "unknown",
        "seen_in": seen_in,
        "direction": direction,
        "victim_ip": victim or "",
        "remote_port": str(remote_port or ""),
        "zeek_uid": uid or "",
        "event_time": ts_to_iso(ts),
        "score": score,
        "score_reason": f"source={meta['source']}({sw})+type={meta['origin']}({tw})+{age_txt}={score}",
        "severity": severity,
        "mitre": mitre_for(meta["source"]),
    }


def main():
    ap = argparse.ArgumentParser(description="Match Zeek logs against platform IOCs and write Wazuh-ready alerts.")
    ap.add_argument("--iocs", required=True)
    ap.add_argument("--conn", help="Zeek conn.log (JSON or TSV)")
    ap.add_argument("--dns", help="Zeek dns.log (JSON or TSV)")
    ap.add_argument("--allowlist")
    ap.add_argument("--out", default="ti_alerts.json", help="alerts file (one JSON line per alert, appended)")
    args = ap.parse_args()

    now = datetime.now(timezone.utc)
    allow = load_allowlist(args.allowlist)
    ips, hosts, stats = load_iocs(args.iocs, allow)
    print(f"IOCs loaded: {stats}")

    alerts, seen = [], set()

    if args.conn:
        for r in read_zeek_log(args.conn):
            orig, resp = r.get("id.orig_h"), r.get("id.resp_h")
            for ioc, direction, victim in ((resp, "outbound", orig), (orig, "inbound", resp)):
                ip = norm_ip(ioc) if ioc else None
                if ip and ip in ips and (r.get("uid"), ip) not in seen:
                    seen.add((r.get("uid"), ip))
                    alerts.append(build_alert(ip, "ip", ips[ip], "conn", direction, victim,
                                              r.get("id.resp_p"), r.get("uid"), r.get("ts"), now))

    if args.dns:
        for r in read_zeek_log(args.dns):
            h = match_host(r.get("query"), hosts)
            if h and (r.get("uid"), h) not in seen:
                seen.add((r.get("uid"), h))
                alerts.append(build_alert(h, "domain", hosts[h], "dns", "outbound", r.get("id.orig_h"),
                                          r.get("id.resp_p"), r.get("uid"), r.get("ts"), now))

    with open(args.out, "a", encoding="utf-8") as f:
        for a in alerts:
            f.write(json.dumps(a, ensure_ascii=False) + "\n")

    print(f"Matches: {len(alerts)}  (written to {args.out})")
    for a in alerts:
        print(f"  [{a['severity']:6}] {a['seen_in']:4} {a['victim_ip']:15} -> {a['ioc']:30} "
              f"src={a['ioc_source']} score={a['score']} mitre={a['mitre']} uid={a['zeek_uid']}")


if __name__ == "__main__":
    main()
