"""Evidence-preserving IOC matching for Zeek logs.

This is the Week 4 Person 2 entry point. It parses conn/dns/http/files logs,
loads original and derived IOCs from the project SQLite database, and writes
separate detections and coverage JSON files. No network enrichment is done.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB = ROOT / "data" / "threat_intel.db"
DEFAULT_ZEEK = ROOT / "zeek" / "logs"
DEFAULT_RESULTS = ROOT / "results"

TYPE_ALIASES = {
    "ipv4": "ip", "ip address": "ip", "ip:port": "ip_port",
    "ip_port": "ip_port", "sha-256": "sha256", "sha-1": "sha1",
    "md-5": "md5", "md5_hash": "md5", "sha1_hash": "sha1",
    "sha256_hash": "sha256", "hostname": "hostname", "domain": "domain",
    "url": "url",
}
HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}
SUPPORTED = {"ip", "ip_port", "domain", "hostname", "url", "md5", "sha1", "sha256"}


def normalize_domain(value):
    if not isinstance(value, str):
        return None
    value = value.strip().rstrip(".").lower()
    if not value or value in {"-", "(empty)"}:
        return None
    try:
        return value.encode("idna").decode("ascii")
    except UnicodeError:
        return None


def normalize_ip(value):
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def normalize_type(value):
    key = re.sub(r"\s+", " ", str(value or "").strip().lower())
    return TYPE_ALIASES.get(key, key.replace(" ", "_"))


def parse_ip_port(value):
    if not isinstance(value, str) or ":" not in value:
        return None
    host, port_text = value.rsplit(":", 1)
    ip = normalize_ip(host)
    try:
        port = int(port_text)
    except ValueError:
        return None
    return (ip, port) if ip and 0 <= port <= 65535 else None


def parse_url(value):
    try:
        parsed = urlsplit(str(value).strip())
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        host = normalize_ip(parsed.hostname) or normalize_domain(parsed.hostname)
        port = parsed.port
        if port is None:
            port = 80 if parsed.scheme.lower() == "http" else 443
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        return {"host": host, "port": port, "path": path, "scheme": parsed.scheme.lower()}
    except (ValueError, UnicodeError):
        return None


def _zeek_timestamp(value):
    try:
        epoch = float(value)
        return epoch, datetime.fromtimestamp(epoch, timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return None, None


def _optional(value, kind=None):
    if value in (None, "", "-", "(empty)"):
        return None
    try:
        if kind == "time":
            return float(value)
        if kind in {"count", "port"}:
            return int(value)
        if kind == "interval":
            return float(value)
    except (ValueError, TypeError):
        return None
    return value


def parse_zeek_log(path):
    """Read Zeek TSV while honoring per-file #fields/#types headers."""
    records, malformed = [], []
    fields = types = None
    path = Path(path)
    with path.open("r", encoding="utf-8", errors="replace", newline="") as stream:
        for line_no, line in enumerate(stream, 1):
            line = line.rstrip("\r\n")
            if line.startswith("#fields\t"):
                fields = line.split("\t")[1:]
                continue
            if line.startswith("#types\t"):
                types = line.split("\t")[1:]
                continue
            if not line or line.startswith("#"):
                continue
            if not fields:
                malformed.append({"line": line_no, "reason": "missing_fields_header"})
                continue
            values = line.split("\t")
            if len(values) != len(fields):
                malformed.append({"line": line_no, "reason": "field_count_mismatch"})
                continue
            type_map = dict(zip(fields, types or []))
            row = {key: _optional(value, type_map.get(key)) for key, value in zip(fields, values)}
            epoch, iso = _zeek_timestamp(row.get("ts"))
            row["timestamp_unix"] = epoch
            row["timestamp"] = iso
            row["uid"] = row.get("uid")
            row["src_ip"] = row.get("id.orig_h")
            row["src_port"] = row.get("id.orig_p")
            row["dst_ip"] = row.get("id.resp_h")
            row["dst_port"] = row.get("id.resp_p")
            if "answers" in row:
                row["answers"] = [] if row["answers"] is None else [
                    part for part in str(row["answers"]).split(",") if part
                ]
            if "conn_uids" in row:
                row["conn_uids"] = [] if row["conn_uids"] is None else [
                    part for part in str(row["conn_uids"]).split(",") if part
                ]
            records.append(row)
    return records, malformed


def load_iocs(db_path):
    """Load feed IOCs and, when present, traceable URL-derived observables."""
    uri = Path(db_path).resolve().as_uri() + "?mode=ro"
    with sqlite3.connect(uri, uri=True) as con:
        con.row_factory = sqlite3.Row
        original = [dict(r) for r in con.execute(
            "SELECT id,ioc,ioc_type,source,threat_type,malware,confidence,"
            "first_seen,last_seen,original_ioc_ref FROM iocs"
        )]
        tables = {r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )}
        derived = []
        if "derived_observables" in tables:
            derived = [dict(r) for r in con.execute(
                "SELECT d.observable,d.observable_type,d.original_ioc_ref,"
                "i.ioc AS original_ioc,i.ioc_type AS original_ioc_type,"
                "i.source,i.threat_type,i.malware,i.confidence,i.id "
                "FROM derived_observables d JOIN iocs i "
                "ON i.original_ioc_ref=d.original_ioc_ref"
            )]
    for item in original:
        item["normalized_type"] = normalize_type(item.get("ioc_type"))
        item["matching_value"] = item.get("ioc")
        item["is_derived"] = False
    for item in derived:
        item["normalized_type"] = normalize_type(item.get("observable_type"))
        item["matching_value"] = item.get("observable")
        item["ioc"] = item.get("original_ioc")
        item["ioc_type"] = item.get("original_ioc_type")
        item["is_derived"] = True
    return original, derived


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _ioc_identity(ioc):
    return (str(ioc.get("source") or ""), str(ioc.get("id") or ioc.get("original_ioc_ref") or ""),
            str(ioc.get("ioc") or ""))


def _evidence(ioc, log, event, matched_field, matched_value, match_type):
    fingerprint = "|".join(map(str, (_ioc_identity(ioc), log, event.get("uid"),
                                      event.get("timestamp"), matched_field, matched_value, match_type)))
    return {
        "match_id": "M-" + hashlib.sha256(fingerprint.encode()).hexdigest()[:16],
        "ioc_id": ioc.get("id"),
        "ioc_value": ioc.get("ioc"),
        "ioc_type": ioc.get("ioc_type"),
        "source": ioc.get("source"),
        "original_ioc_ref": ioc.get("original_ioc_ref"),
        "is_derived_observable": bool(ioc.get("is_derived")),
        "derived_observable": ioc.get("matching_value") if ioc.get("is_derived") else None,
        "threat_type": ioc.get("threat_type"),
        "malware": ioc.get("malware"),
        "confidence": ioc.get("confidence"),
        "timestamp": event.get("timestamp"),
        "timestamp_unix": event.get("timestamp_unix"),
        "uid": event.get("uid"),
        "evidence_log": log,
        "matched_field": matched_field,
        "matched_value": matched_value,
        "match_type": match_type,
        "src_ip": event.get("src_ip"),
        "src_port": event.get("src_port"),
        "dst_ip": event.get("dst_ip"),
        "dst_port": event.get("dst_port"),
        "protocol": event.get("proto"),
        "conn_state": event.get("conn_state"),
        "domain": event.get("query"),
        "http_host": event.get("host"),
        "http_uri": event.get("uri"),
        "file_uid": event.get("fuid"),
        "filename": event.get("filename"),
        "evidence_note": "IOC value matched the recorded Zeek field; this finding alone does not prove compromise.",
    }


def match_iocs(iocs, logs):
    """Return evidence-backed match events and a per-original-IOC coverage report."""
    detections, context_index = [], {}
    seen, context_seen = set(), set()
    checked_types = set(logs)

    def add(ioc, log, event, field, value, match_type):
        rec = _evidence(ioc, log, event, field, value, match_type)
        if ioc.get("is_derived") or match_type == "URL_HOST_MATCH":
            if ioc.get("is_derived"):
                rec["match_type"] = "DERIVED_URL_OBSERVABLE_CONTEXT"
                rec["evidence_note"] = (
                    "A URL-derived host/IP observable overlaps this network event. "
                    "This is contextual evidence only, not a confirmed match to the full URL."
                )
            else:
                rec["match_type"] = "URL_HOST_CONTEXT"
                rec["evidence_note"] = (
                    "The HTTP host matches the host of an original URL IOC, "
                    "but the URI does not confirm the full URL. Context only."
                )
            if rec["match_id"] not in context_seen:
                context_seen.add(rec["match_id"])
                key = (log, field, str(value), rec["match_type"])
                summary = context_index.get(key)
                if summary is None:
                    summary = {
                        "context_only": True,
                        "evidence_log": log,
                        "matched_field": field,
                        "matched_value": value,
                        "match_type": rec["match_type"],
                        "association_count": 0,
                        "related_url_ioc_refs_sample": [],
                        "evidence_samples": [],
                        "evidence_note": rec["evidence_note"],
                        "_refs": set(),
                        "_sample_uids": set(),
                    }
                    context_index[key] = summary
                summary["association_count"] += 1
                ref = rec.get("original_ioc_ref")
                if ref and ref not in summary["_refs"]:
                    summary["_refs"].add(ref)
                    if len(summary["related_url_ioc_refs_sample"]) < 5:
                        summary["related_url_ioc_refs_sample"].append(ref)
                uid = rec.get("uid")
                if uid and uid not in summary["_sample_uids"] and len(summary["evidence_samples"]) < 3:
                    summary["_sample_uids"].add(uid)
                    summary["evidence_samples"].append({
                        "timestamp": rec.get("timestamp"),
                        "uid": uid,
                        "src_ip": rec.get("src_ip"),
                        "dst_ip": rec.get("dst_ip"),
                    })
        elif rec["match_id"] not in seen:
            seen.add(rec["match_id"])
            detections.append(rec)

    domain_index, ip_index, ipport_index, urls_by_host, hashes = {}, {}, {}, {}, {}
    for ioc in iocs:
        kind = ioc["normalized_type"]
        val = ioc.get("matching_value")
        if val is None or kind == "port":
            continue
        if kind in {"domain", "hostname"}:
            key = normalize_domain(val)
            if key: domain_index.setdefault(key, []).append(ioc)
        elif kind == "ip":
            key = normalize_ip(val)
            if key: ip_index.setdefault(key, []).append(ioc)
        elif kind == "ip_port":
            key = parse_ip_port(val)
            if key: ipport_index.setdefault(key, []).append(ioc)
        elif kind == "url":
            parsed = parse_url(val)
            if parsed:
                urls_by_host.setdefault(parsed["host"], []).append((ioc, parsed))
        elif kind in HASH_LENGTHS:
            digest = str(val).strip().lower()
            if len(digest) == HASH_LENGTHS[kind] and re.fullmatch(r"[0-9a-f]+", digest):
                hashes.setdefault(kind, {}).setdefault(digest, []).append(ioc)

    for event in logs.get("dns.log", []):
        query = normalize_domain(event.get("query"))
        if query:
            labels = query.split(".")
            for index in range(len(labels)):
                suffix = ".".join(labels[index:])
                for ioc in domain_index.get(suffix, []):
                    add(ioc, "dns.log", event, "query", query,
                        "EXACT_DOMAIN" if index == 0 else "SUBDOMAIN_OF_IOC_DOMAIN")
        for answer in event.get("answers") or []:
            ip = normalize_ip(answer)
            for ioc in ip_index.get(ip, []) if ip else []:
                add(ioc, "dns.log", event, "answers", ip, "EXACT_IP_DNS_ANSWER")

    for event in logs.get("conn.log", []):
        for ip_field, port_field in (("id.orig_h", "id.orig_p"), ("id.resp_h", "id.resp_p")):
            ip = normalize_ip(event.get(ip_field))
            port = event.get(port_field)
            for ioc in ip_index.get(ip, []) if ip else []:
                add(ioc, "conn.log", event, ip_field, ip, "EXACT_IP_ENDPOINT")
            try: pair = (ip, int(port))
            except (TypeError, ValueError): pair = None
            if pair and pair[0] and 0 <= pair[1] <= 65535:
                for ioc in ipport_index.get(pair, []):
                    add(ioc, "conn.log", event, f"{ip_field}:{port_field}",
                        f"{pair[0]}:{pair[1]}", "EXACT_IP_PORT")

    for event in logs.get("http.log", []):
        host_raw = event.get("host")
        try:
            parsed_host = urlsplit("//" + str(host_raw)).hostname if host_raw else None
            host_port = urlsplit("//" + str(host_raw)).port if host_raw else None
        except ValueError:
            parsed_host, host_port = None, None
        host = normalize_ip(parsed_host) or normalize_domain(parsed_host)
        uri = str(event.get("uri") or "/")
        
        if host:
            labels = host.split(".") if not normalize_ip(host) else [host]
            for index in range(len(labels)):
                suffix = ".".join(labels[index:])
                for ioc in domain_index.get(suffix, []):
                    add(
                        ioc, "http.log", event, "host", host,
                        "EXACT_HTTP_HOST" if index == 0 else "SUBDOMAIN_OF_IOC_DOMAIN"
                    )

            for ioc, parts in urls_by_host.get(host, []):
                if host_port is not None and host_port != parts["port"]:
                    continue

                if uri == parts["path"]:
                    add(
                        ioc, "http.log", event, "host+uri",
                        str(host_raw) + uri, "EXACT_FULL_URL"
                    )
                else:
                    add(
                        ioc, "http.log", event, "host", host,
                        "URL_HOST_MATCH"
                    )

        for ip_field, port_field in (("id.orig_h", "id.orig_p"), ("id.resp_h", "id.resp_p")):
            ip = normalize_ip(event.get(ip_field))
            for ioc in ip_index.get(ip, []) if ip else []:
                add(ioc, "http.log", event, ip_field, ip, "EXACT_IP_HTTP_ENDPOINT")

    for event in logs.get("files.log", []):
        for kind, index in hashes.items():
            digest = str(event.get(kind) or "").strip().lower()
            if digest and digest in index:
                for ioc in index[digest]:
                    add(ioc, "files.log", event, kind, digest,
                        f"EXACT_{kind.upper()}_FILE_HASH")

    detections.sort(key=lambda row: (row.get("timestamp_unix") is None,
                                     row.get("timestamp_unix") or 0, row["match_id"]))
    unique_originals = {_ioc_identity(ioc): ioc for ioc in iocs if not ioc.get("is_derived")}
    # Build a set once; avoid scanning every detection for every IOC.
    detected_original_keys = {
        (str(d.get("source") or ""), str(d.get("ioc_id") or ""),
         str(d.get("ioc_value") or ""))
        for d in detections
        if not d.get("is_derived_observable") or d.get("ioc_type") != "url"
    }
    detection_keys = {
        key for key, ioc in unique_originals.items()
        if (str(ioc.get("source") or ""), str(ioc.get("id") or ""),
            str(ioc.get("ioc") or "")) in detected_original_keys
    }
    supported_by_evidence = {
        "ip": bool(checked_types & {"conn.log", "dns.log", "http.log"}),
        "ip_port": "conn.log" in checked_types,
        "domain": bool(checked_types & {"dns.log", "http.log"}),
        "hostname": bool(checked_types & {"dns.log", "http.log"}),
        "url": "http.log" in checked_types,
        "md5": "files.log" in checked_types,
        "sha1": "files.log" in checked_types,
        "sha256": "files.log" in checked_types,
    }
    buckets = {}
    for key, ioc in unique_originals.items():
        kind = ioc["normalized_type"]
        eligible = kind in SUPPORTED and supported_by_evidence.get(kind, False)
        bucket = buckets.setdefault(kind, {"total": 0, "eligible": 0, "checked": 0,
                                            "matched": 0, "unmatched": 0, "unsupported": 0})
        bucket["total"] += 1
        if eligible:
            bucket["eligible"] += 1
            bucket["checked"] += 1
            if key in detection_keys:
                bucket["matched"] += 1
            else:
                bucket["unmatched"] += 1
        else:
            bucket["unsupported"] += 1
    coverage = {
        "schema_version": 1,
        "denominator": "unique original IOC records; derived observables are excluded",
        "log_availability": {name: name in checked_types for name in
                             ("conn.log", "dns.log", "http.log", "files.log")},
        "by_original_ioc_type": dict(sorted(buckets.items())),
        "totals": {key: sum(item[key] for item in buckets.values())
                   for key in ("total", "eligible", "checked", "matched", "unmatched", "unsupported")},
        "unique_detection_events": len(detections),
        "limitations": [
            "A match is an observed indicator in the specified Zeek field, not proof of compromise.",
            "URL host matches are host-level evidence; only EXACT_FULL_URL matched both HTTP host and URI.",
            "Hash IOC coverage is eligible only when files.log is supplied; absent hash evidence is unsupported, not unmatched.",
            "When an IOC type lacks its required Zeek log, those records are unsupported and excluded from the checked denominator.",
            "Derived observables retain their original IOC reference and are not counted as additional original IOCs.",
        ],
    }
    context_matches = []
    for summary in context_index.values():
        summary["related_url_ioc_count"] = len(summary.pop("_refs"))
        summary.pop("_sample_uids")
        context_matches.append(summary)
    context_matches.sort(key=lambda row: (
        row["evidence_log"], row["matched_field"], str(row["matched_value"])
    ))
    coverage["derived_observable_context_groups"] = len(context_matches)
    coverage["derived_observable_context_associations"] = sum(
        row["association_count"] for row in context_matches
    )
    coverage["derived_observable_context_by_log"] = dict(
        Counter({name: sum(row["association_count"] for row in context_matches
                           if row["evidence_log"] == name)
                 for name in {row["evidence_log"] for row in context_matches}})
    )
    return detections, coverage, context_matches


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--zeek-dir", type=Path, default=DEFAULT_ZEEK)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--log", action="append", default=[],
                        help="Specific Zeek log path; repeatable. Defaults to available conn/dns/http/files logs in --zeek-dir.")
    args = parser.parse_args(argv)
    originals, derived = load_iocs(args.db)
    paths = [Path(p) for p in args.log] if args.log else [
        args.zeek_dir / name for name in ("conn.log", "dns.log", "http.log", "files.log")
        if (args.zeek_dir / name).is_file()
    ]
    if not paths:
        parser.error(f"No Zeek logs found under {args.zeek_dir}; provide --log.")
    logs, malformed = {}, {}
    for path in paths:
        name = path.name
        if name not in {"conn.log", "dns.log", "http.log", "files.log"}:
            parser.error(f"Unsupported Zeek log name: {name}")
        logs[name], malformed[name] = parse_zeek_log(path)
    detections, coverage, context_matches = match_iocs(originals + derived, logs)
    coverage["input_records"] = {name: len(rows) for name, rows in logs.items()}
    coverage["malformed_lines"] = {name: len(rows) for name, rows in malformed.items()}
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "detections_person2.json").write_text(
        json.dumps(detections, indent=2, ensure_ascii=False), encoding="utf-8")
    (args.output_dir / "ioc_coverage_person2.json").write_text(
        json.dumps(coverage, indent=2, ensure_ascii=False), encoding="utf-8")
    (args.output_dir / "derived_observable_context_person2.json").write_text(
        json.dumps(context_matches, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Original IOCs: {len(originals):,}; derived observables: {len(derived):,}")
    print(f"Zeek records: {coverage['input_records']}")
    print(f"Malformed lines: {coverage['malformed_lines']}")
    print(f"Detection events: {len(detections):,}")
    print(f"Derived-observable context groups (not detections): {len(context_matches):,}")
    print(f"Derived-observable context associations: {coverage['derived_observable_context_associations']:,}")
    print(f"Coverage: {coverage['totals']}")
    print(f"Outputs: {args.output_dir / 'detections_person2.json'}")
    print(f"         {args.output_dir / 'ioc_coverage_person2.json'}")
    print(f"         {args.output_dir / 'derived_observable_context_person2.json'}")


if __name__ == "__main__":
    main()

