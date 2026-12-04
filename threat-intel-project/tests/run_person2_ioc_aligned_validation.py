"""Create labeled synthetic Zeek logs that match real IOC values in the DB.

No network traffic is sent. The generated Zeek logs and detections are synthetic
validation artifacts and must never be reported as observations from a real PCAP.
"""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "network"))
from zeek_detection_engine import (  # noqa: E402
    match_iocs, normalize_domain, normalize_ip, normalize_type, parse_ip_port,
    parse_url, parse_zeek_log,
)

DB_FILE = ROOT / "data" / "threat_intel.db"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "person2_ioc_aligned"
RESULT_DIR = ROOT / "results"
LABEL = "SYNTHETIC_IOC_ALIGNED_VALIDATION"

CONN_HEADER = (
    "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n"
    "#path\tconn\n#open\t2026-11-26-00-00-00\n"
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tconn_state\n"
    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tstring\n"
)
DNS_HEADER = (
    "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n"
    "#path\tdns\n#open\t2026-11-26-00-00-00\n"
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery\tqtype_name\trcode_name\tanswers\n"
    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tstring\tstring\tvector[string]\n"
)
HTTP_HEADER = (
    "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n"
    "#path\thttp\n#open\t2026-11-26-00-00-00\n"
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tmethod\thost\turi\tstatus_code\n"
    "#types\ttime\tstring\taddr\tport\taddr\tport\tstring\tstring\tstring\tcount\n"
)
FILES_HEADER = (
    "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n"
    "#path\tfiles\n#open\t2026-11-26-00-00-00\n"
    "#fields\tts\tfuid\tsource\tmime_type\tfilename\tseen_bytes\ttotal_bytes\tmd5\tsha1\tsha256\n"
    "#types\ttime\tstring\tstring\tstring\tstring\tcount\tcount\tstring\tstring\tstring\n"
)


def load_candidate_iocs():
    uri = DB_FILE.resolve().as_uri() + "?mode=ro"
    with sqlite3.connect(uri, uri=True) as db:
        db.row_factory = sqlite3.Row
        rows = db.execute(
            "SELECT id,ioc,ioc_type,source,threat_type,malware,confidence,"
            "first_seen,last_seen,original_ioc_ref FROM iocs "
            "WHERE ioc IS NOT NULL ORDER BY source,id"
        ).fetchall()
    selected, used_values = {}, set()
    wanted = ("domain", "hostname", "ip", "ip:port", "url",
              "md5_hash", "sha1_hash", "sha256_hash")
    for row in rows:
        item = dict(row)
        original_kind = str(item["ioc_type"]).lower()
        if original_kind not in wanted or original_kind in selected:
            continue
        value = str(item["ioc"]).strip()
        kind = normalize_type(original_kind)
        if (item["source"], value) in used_values:
            continue
        if kind in {"domain", "hostname"} and not normalize_domain(value):
            continue
        if kind == "ip" and not normalize_ip(value):
            continue
        if kind == "ip_port" and not parse_ip_port(value):
            continue
        if kind == "url" and not parse_url(value):
            continue
        if kind in {"md5", "sha1", "sha256"}:
            expected = {"md5": 32, "sha1": 40, "sha256": 64}[kind]
            if len(value) != expected or any(c not in "0123456789abcdefABCDEF" for c in value):
                continue
        item["normalized_type"] = kind
        item["matching_value"] = value
        item["is_derived"] = False
        selected[original_kind] = item
        used_values.add((item["source"], value))
    missing = [kind for kind in wanted if kind not in selected]
    if missing:
        raise RuntimeError(f"Could not find valid production IOC examples for: {missing}")
    return selected


def zeek_row(*values):
    return "\t".join("-" if v is None else str(v) for v in values) + "\n"


def build_logs(selected):
    conn_rows, dns_rows, http_rows, files_rows = [], [], [], []
    safe_client, safe_dns, safe_answer = "192.0.2.10", "192.0.2.53", "198.51.100.200"
    port = 50000
    ts = 1795651200.0

    for index, original_kind in enumerate(("domain", "hostname"), 1):
        item = selected[original_kind]
        value = normalize_domain(item["ioc"])
        dns_rows.append(zeek_row(ts + index, f"SYN-DNS-{index}", safe_client, 53000 + index,
                                 safe_dns, 53, "udp", value, "A", "NOERROR", safe_answer))
    ip_item = selected["ip"]
    conn_rows.append(zeek_row(ts + 3, "SYN-IP", safe_client, port,
                              normalize_ip(ip_item["ioc"]), 443, "tcp", "ssl", "SF"))
    ipport_item = selected["ip:port"]
    ipport, ioc_port = parse_ip_port(ipport_item["ioc"])
    conn_rows.append(zeek_row(ts + 4, "SYN-IPPORT", safe_client, port + 1,
                              ipport, ioc_port, "tcp", "unknown", "SF"))

    url_item = selected["url"]
    parts = parse_url(url_item["ioc"])
    host = parts["host"]
    if ":" in host and not host.startswith("["):
        host_header = f"[{host}]:{parts['port']}"
    else:
        host_header = f"{host}:{parts['port']}"
    http_rows.append(zeek_row(ts + 5, "SYN-URL", safe_client, port + 2,
                              safe_answer, parts["port"], "GET", host_header,
                              parts["path"], 200))

    for index, original_kind in enumerate(("md5_hash", "sha1_hash", "sha256_hash"), 1):
        item = selected[original_kind]
        hashes = {"md5": "-", "sha1": "-", "sha256": "-"}
        hashes[item["normalized_type"]] = item["ioc"].lower()
        files_rows.append(zeek_row(ts + 5 + index, f"SYN-FILE-{index}", "HTTP",
                                   "application/octet-stream", f"sample-{index}.bin",
                                   128, 128, hashes["md5"], hashes["sha1"], hashes["sha256"]))

    # Deliberate non-matches prove that unrelated fields do not create hits.
    dns_rows.append(zeek_row(ts + 20, "SYN-DNS-NEG", safe_client, 53100, safe_dns, 53,
                             "udp", "unrelated.invalid", "A", "NXDOMAIN", "-"))
    conn_rows.append(zeek_row(ts + 21, "SYN-CONN-NEG", safe_client, 55000,
                              "203.0.113.250", 65000, "tcp", "unknown", "SF"))
    http_rows.append(zeek_row(ts + 22, "SYN-HTTP-NEG", safe_client, 55001,
                              safe_answer, 80, "GET", "unrelated.invalid", "/no-match", 404))
    files_rows.append(zeek_row(ts + 23, "SYN-FILE-NEG", "HTTP", "application/octet-stream",
                               "unrelated.bin", 4, 4, "0" * 32, "0" * 40, "0" * 64))

    return {
        "conn.log": CONN_HEADER + "".join(conn_rows) + "#close\t2026-11-26-00-00-30\n",
        "dns.log": DNS_HEADER + "".join(dns_rows) + "#close\t2026-11-26-00-00-30\n",
        "http.log": HTTP_HEADER + "".join(http_rows) + "#close\t2026-11-26-00-00-30\n",
        "files.log": FILES_HEADER + "".join(files_rows) + "#close\t2026-11-26-00-00-30\n",
    }


def main():
    selected = load_candidate_iocs()
    logs_text = build_logs(selected)
    FIXTURE_DIR.mkdir(parents=True, exist_ok=True)
    parsed_logs = {}
    malformed = {}
    for name, content in logs_text.items():
        path = FIXTURE_DIR / name
        path.write_text(content, encoding="utf-8", newline="")
        parsed_logs[name], malformed[name] = parse_zeek_log(path)
    detections, coverage, contexts = match_iocs(list(selected.values()), parsed_logs)
    for finding in detections:
        finding["dataset_label"] = LABEL
    coverage.update({
        "dataset_label": LABEL,
        "fixture_note": "Zeek records were generated locally from selected IOC values. No packets were sent and this is not evidence of real activity.",
        "selected_ioc_types": list(selected),
        "malformed_lines": {name: len(items) for name, items in malformed.items()},
        "expected_negative_events": ["SYN-DNS-NEG", "SYN-CONN-NEG", "SYN-HTTP-NEG", "SYN-FILE-NEG"],
    })
    expected = set(selected)
    matched_types = {str(row["ioc_type"]).lower() for row in detections}
    missing = expected - matched_types
    if missing:
        raise SystemExit(f"Synthetic validation failed; no hit for: {sorted(missing)}")
    if any((row.get("uid") or "").endswith("-NEG") for row in detections):
        raise SystemExit("Synthetic validation failed; a negative fixture event matched.")
    (RESULT_DIR / "person2_ioc_aligned_validation.json").write_text(
        json.dumps(detections, indent=2, ensure_ascii=False), encoding="utf-8")
    (RESULT_DIR / "person2_ioc_aligned_coverage.json").write_text(
        json.dumps(coverage, indent=2, ensure_ascii=False), encoding="utf-8")
    (FIXTURE_DIR / "manifest.json").write_text(json.dumps({
        "dataset_label": LABEL,
        "notice": coverage["fixture_note"],
        "selected_iocs": [
            {"ioc_type": row["ioc_type"], "source": row["source"],
             "ioc": row["ioc"], "original_ioc_ref": row["original_ioc_ref"]}
            for row in selected.values()
        ],
        "log_records": {name: len(records) for name, records in parsed_logs.items()},
        "malformed_lines": coverage["malformed_lines"],
        "positive_matches": len(detections),
        "contextual_matches": len(contexts),
        "negative_event_uids": coverage["expected_negative_events"],
    }, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Dataset: {LABEL}")
    print(f"Selected original IOC types matched: {len(matched_types)}/{len(expected)}")
    print(f"Positive evidence records: {len(detections)}")
    print(f"Negative events matched: 0")
    print(f"Malformed log rows: {coverage['malformed_lines']}")
    print(f"Fixture logs and manifest: {FIXTURE_DIR}")
    print(f"Detection proof: {RESULT_DIR / 'person2_ioc_aligned_validation.json'}")
    print(f"Coverage proof: {RESULT_DIR / 'person2_ioc_aligned_coverage.json'}")
    print("These are generated validation data, not official PCAP findings.")


if __name__ == "__main__":
    main()
