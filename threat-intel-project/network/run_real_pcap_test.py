
import json
import sys
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

ROOT = Path(__file__).resolve().parent.parent
LOG_DIR = ROOT / "zeek" / "real-test" / "mta-2025-01-22"
OUTPUT_DIR = ROOT / "results" / "real-test"

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ioc_matcher import load_iocs, run_matching, to_detection_record


def parse_optional(value, data_type=str):
    if value in (None, "-", "(empty)", ""):
        return None
    try:
        return data_type(value)
    except (ValueError, TypeError):
        return None


def parse_vector(value):
    if value in (None, "-", "(empty)", ""):
        return []
    return [x.strip() for x in value.split(",") if x.strip()]


def read_zeek_log(path):
    fields = None
    records = []
    malformed = 0

    with open(path, "r", encoding="utf-8") as file:
        for line in file:
            line = line.rstrip("\r\n")

            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue

            if line.startswith("#") or not line:
                continue

            if fields is None:
                continue

            values = line.split("\t")

            if len(values) != len(fields):
                malformed += 1
                continue

            records.append(dict(zip(fields, values)))

    return records, malformed


def convert_timestamp(value):
    unix_time = parse_optional(value, float)

    if unix_time is None:
        return None, None

    timestamp = datetime.fromtimestamp(
        unix_time, timezone.utc
    ).isoformat()

    return timestamp, unix_time


def parse_dns_log(path):
    raw_records, malformed = read_zeek_log(path)
    records = []

    for row in raw_records:
        timestamp, timestamp_unix = convert_timestamp(row.get("ts"))

        records.append({
            "timestamp": timestamp,
            "timestamp_unix": timestamp_unix,
            "uid": parse_optional(row.get("uid")),
            "src_ip": parse_optional(row.get("id.orig_h")),
            "src_port": parse_optional(row.get("id.orig_p"), int),
            "dst_ip": parse_optional(row.get("id.resp_h")),
            "dst_port": parse_optional(row.get("id.resp_p"), int),
            "protocol": parse_optional(row.get("proto")),
            "domain": parse_optional(row.get("query")),
            "query_type": parse_optional(row.get("qtype_name")),
            "response_code": parse_optional(row.get("rcode_name")),
            "answers": parse_vector(row.get("answers"))
        })

    return records, malformed


def parse_conn_log(path):
    raw_records, malformed = read_zeek_log(path)
    records = []

    for row in raw_records:
        timestamp, timestamp_unix = convert_timestamp(row.get("ts"))

        records.append({
            "timestamp": timestamp,
            "timestamp_unix": timestamp_unix,
            "uid": parse_optional(row.get("uid")),
            "src_ip": parse_optional(row.get("id.orig_h")),
            "src_port": parse_optional(row.get("id.orig_p"), int),
            "dst_ip": parse_optional(row.get("id.resp_h")),
            "dst_port": parse_optional(row.get("id.resp_p"), int),
            "protocol": parse_optional(row.get("proto")),
            "service": parse_optional(row.get("service")),
            "duration": parse_optional(row.get("duration"), float),
            "orig_bytes": parse_optional(row.get("orig_bytes"), int),
            "resp_bytes": parse_optional(row.get("resp_bytes"), int),
            "conn_state": parse_optional(row.get("conn_state"))
        })

    return records, malformed


def main():
    dns_path = LOG_DIR / "dns.log"
    conn_path = LOG_DIR / "conn.log"

    if not dns_path.exists() or not conn_path.exists():
        raise FileNotFoundError("Required Zeek logs were not found.")

    print("Loading real PCAP Zeek logs...")

    dns_records, dns_malformed = parse_dns_log(dns_path)
    conn_records, conn_malformed = parse_conn_log(conn_path)

    print("DNS records:", len(dns_records))
    print("Connection records:", len(conn_records))
    print("Malformed DNS lines:", dns_malformed)
    print("Malformed connection lines:", conn_malformed)

    print("\nLoading original IOCs from read-only database...")
    iocs = load_iocs()
    print("Original IOCs loaded:", len(iocs))

    print("\nRunning the project's original IOC matcher...")

    matches = run_matching(
        iocs,
        dns_records,
        conn_records,
        verbose=True
    )

    detections = [
        to_detection_record(match)
        for match in matches
    ]

    match_types = Counter(
        match["match_type"] for match in matches
    )

    unique_iocs = {
        (
            match["ioc"]["ioc"],
            match["ioc"]["ioc_type"],
            match["ioc"]["source"]
        )
        for match in matches
    }

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    detections_path = OUTPUT_DIR / "real_pcap_detections.json"
    summary_path = OUTPUT_DIR / "real_pcap_summary.json"

    with open(detections_path, "w", encoding="utf-8") as file:
        json.dump(detections, file, indent=2, ensure_ascii=False)

    summary = {
        "test_type": "real_pcap_validation",
        "pcap_log_directory": str(LOG_DIR),
        "database_mode": "read_only",
        "original_iocs_loaded": len(iocs),
        "dns_records": len(dns_records),
        "connection_records": len(conn_records),
        "malformed_dns_lines": dns_malformed,
        "malformed_connection_lines": conn_malformed,
        "total_match_events": len(matches),
        "unique_matched_iocs": len(unique_iocs),
        "matches_by_type": dict(match_types),
        "http_matching": "Not included in this run; HTTP matcher is separate.",
        "hash_matching": "Not included in this run."
    }

    with open(summary_path, "w", encoding="utf-8") as file:
        json.dump(summary, file, indent=2, ensure_ascii=False)

    print("\n========== REAL PCAP TEST SUMMARY ==========")
    print("Total match events:", len(matches))
    print("Unique matched IOCs:", len(unique_iocs))

    for match_type, count in match_types.most_common():
        print(f"{match_type}: {count}")

    print("\nDetection output:", detections_path)
    print("Summary output:", summary_path)
    print("Original database and detection files were not modified.")


if __name__ == "__main__":
    main()
