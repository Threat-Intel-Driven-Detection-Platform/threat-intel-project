
import sys
import csv
import json
import sqlite3
import subprocess
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "network"))

import ioc_matcher as old
import match_zeek_logs as reference

DB = ROOT / "data/threat_intel.db"
LOGS = ROOT / "zeek/real-test/scan-probes"
OUT = ROOT / "results/benchmark"

OUT.mkdir(parents=True, exist_ok=True)

for name in ("conn", "dns"):
    path = LOGS / f"{name}.log"
    if not path.exists() or not path.stat().st_size:
        raise RuntimeError(f"Missing log: {path}")

con = sqlite3.connect(
    DB.resolve().as_uri() + "?mode=ro",
    uri=True
)
con.row_factory = sqlite3.Row

original = [
    dict(r) for r in con.execute("SELECT * FROM iocs")
]

con.close()

print("Original IOC records:", len(original))

# ------------------------------------
# Matcher 1: Wazuh reference matcher
# ------------------------------------

csv_path = OUT / "benchmark_iocs.csv"

with csv_path.open("w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(
        f,
        fieldnames=[
            "indicator", "type",
            "source", "first_seen"
        ]
    )
    writer.writeheader()

    for row in original:
        kind = str(row["ioc_type"]).lower()

        if kind in ("ip", "ipv4", "ipv6"):
            kind = "ip"

        elif kind in (
            "md5_hash", "sha1_hash", "sha256_hash",
            "md5", "sha1", "sha256"
        ):
            kind = "hash"

        writer.writerow({
            "indicator": row["ioc"],
            "type": kind,
            "source": row["source"],
            "first_seen": row.get("first_seen") or ""
        })

reference_out = OUT / "reference_alerts.json"
reference_out.write_text("", encoding="utf-8")

print("\nRunning reference matcher...")

subprocess.run([
    sys.executable,
    str(ROOT / "network/match_zeek_logs.py"),
    "--iocs", str(csv_path),
    "--conn", str(LOGS / "conn.log"),
    "--dns", str(LOGS / "dns.log"),
    "--out", str(reference_out)
], check=True)

with reference_out.open(encoding="utf-8") as f:
    ref_alerts = [
        json.loads(line)
        for line in f if line.strip()
    ]

ref_direct = [
    a for a in ref_alerts
    if a.get("ioc_origin") == "ip_table"
]

ref_context = [
    a for a in ref_alerts
    if a.get("ioc_origin") in (
        "url_host", "url_host_ip"
    )
]

# ------------------------------------
# Matcher 2: existing IOC matcher
# ------------------------------------

def adapt(row):
    ts = row.get("ts")

    answers = row.get("answers") or []

    if isinstance(answers, str):
        answers = (
            [] if answers in ("-", "(empty)")
            else answers.split(",")
        )

    return {
        "uid": row.get("uid"),
        "timestamp": ts,
        "timestamp_unix": float(ts) if ts else 0,
        "src_ip": row.get("id.orig_h"),
        "src_port": row.get("id.orig_p"),
        "dst_ip": row.get("id.resp_h"),
        "dst_port": row.get("id.resp_p"),
        "protocol": row.get("proto"),
        "domain": row.get("query"),
        "answers": answers
    }

print("\nPreparing network records...")

conn_records = [
    adapt(r)
    for r in reference.read_zeek_log(
        LOGS / "conn.log"
    )
]

dns_records = [
    adapt(r)
    for r in reference.read_zeek_log(
        LOGS / "dns.log"
    )
]

old.DB_FILE = DB

print("\nRunning existing IOC matcher...")

old_iocs = old.load_iocs()

old_matches = old.run_matching(
    old_iocs,
    dns_records,
    conn_records
)

old_direct = []
old_context = []

for match in old_matches:
    ioc = match["ioc"]

    if (
        ioc.get("is_derived")
        or match["match_type"] == "URL_IP_PORT_MATCH"
    ):
        old_context.append(match)
    else:
        old_direct.append(match)

old_output = [
    old.to_detection_record(m)
    for m in old_matches
]

(OUT / "old_matches.json").write_text(
    json.dumps(old_output, indent=2),
    encoding="utf-8"
)

# Release large intermediate data
del conn_records, dns_records
del old_matches, old_iocs, old_output

# ------------------------------------
# Matcher 3: unified matcher
# ------------------------------------

print("\nRunning unified matcher...")

unified_out = OUT / "unified"

subprocess.run([
    sys.executable,
    str(ROOT / "network/unified_ioc_matcher.py"),
    "--iocs", str(DB),
    "--zeek-dir", str(LOGS),
    "--output-dir", str(unified_out),
    "--dataset", "REAL_PCAP_2026_11_25"
], check=True)

unified = json.loads(
    (unified_out / "coverage.json").read_text(
        encoding="utf-8"
    )
)

# ------------------------------------
# Final comparison
# ------------------------------------

summary = {
    "original_iocs": len(original),

    "reference_matcher": {
        "total_matches": len(ref_alerts),
        "direct_events": len(ref_direct),
        "context_events": len(ref_context),
        "unique_direct_values": len({
            a["ioc"] for a in ref_direct
        })
    },

    "existing_matcher": {
        "total_matches": (
            len(old_direct) + len(old_context)
        ),
        "direct_events": len(old_direct),
        "context_events": len(old_context),
        "unique_direct_ioc_records": len({
            (
                m["ioc"].get("source"),
                m["ioc"].get("id")
            )
            for m in old_direct
        }),
        "direct_match_types": dict(Counter(
            m["match_type"] for m in old_direct
        ))
    },

    "unified_matcher": {
        "direct_events": unified["detection_events"],
        "unique_matched_iocs": unified["unique_matched_iocs"],
        "context_associations": unified["context_associations"],
        "coverage_percent": unified["coverage_percent"],
        "match_rate_percent": unified["match_rate_percent"],
        "matches_by_type": unified["matches_by_type"]
    }
}

report = OUT / "comparison.json"

report.write_text(
    json.dumps(summary, indent=2),
    encoding="utf-8"
)

print("\n========== FINAL BENCHMARK ==========")
print(json.dumps(summary, indent=2))
print("\nSaved:", report)
