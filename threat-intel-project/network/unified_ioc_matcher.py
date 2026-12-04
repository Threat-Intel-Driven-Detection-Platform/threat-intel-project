
import argparse
import csv
import hashlib
import ipaddress
import json
import sqlite3
from pathlib import Path
from collections import defaultdict, Counter
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent

SOURCE_WEIGHTS = {
    "otx": 25,
    "urlhaus": 35,
    "threatfox": 40,
    "feodotracker": 45
}

TYPE_WEIGHTS = {
    "EXACT_IP": 30,
    "EXACT_IP_PORT": 35,
    "EXACT_DOMAIN": 30,
    "SUBDOMAIN": 20,
    "EXACT_URL": 40,
    "EXACT_HASH": 45,
    "URL_HOST_CONTEXT": 10,
    "URL_IP_CONTEXT": 10,
    "URL_ENDPOINT_CONTEXT": 15
}


def refang(value):
    value = str(value or "").strip()
    return (
        value.replace("hxxp", "http")
        .replace("[.]", ".")
        .replace("(.)", ".")
        .replace("[:]", ":")
    )


def norm_ip(value):
    try:
        return str(ipaddress.ip_address(refang(value)))
    except ValueError:
        return None


def norm_domain(value):
    value = refang(value).lower().rstrip(".")
    return value if value not in ("", "-") else None


def norm_port(value):
    try:
        value = int(value)
        return value if 0 <= value <= 65535 else None
    except (ValueError, TypeError):
        return None


def parse_endpoint(value):
    try:
        ip, port = refang(value).rsplit(":", 1)
        ip = norm_ip(ip.strip("[]"))
        port = norm_port(port)

        if ip and port is not None:
            return ip, port
    except ValueError:
        pass

    return None


def parse_url(value):
    try:
        u = urlsplit(refang(value))

        if u.scheme.lower() not in ("http", "https"):
            return None

        if not u.hostname:
            return None

        host = norm_ip(u.hostname) or norm_domain(u.hostname)
        port = u.port

        if port is None:
            port = 443 if u.scheme.lower() == "https" else 80

        return (
            u.scheme.lower(),
            host,
            port,
            u.path or "/",
            u.query
        )
    except ValueError:
        return None


def norm_type(value):
    value = str(value or "").lower().strip()

    return {
        "ipv4": "ip",
        "ipv6": "ip",
        "ip_address": "ip",
        "ip_port": "ip:port",
        "md5_hash": "md5",
        "sha1_hash": "sha1",
        "sha256_hash": "sha256"
    }.get(value, value)


def load_iocs(path):
    path = Path(path)

    if path.suffix.lower() == ".db":
        con = sqlite3.connect(
            path.resolve().as_uri() + "?mode=ro",
            uri=True
        )
        con.row_factory = sqlite3.Row

        try:
            rows = [
                dict(r)
                for r in con.execute("SELECT * FROM iocs")
            ]
        finally:
            con.close()

    elif path.suffix.lower() == ".json":
        rows = json.loads(
            path.read_text(encoding="utf-8-sig")
        )

        if isinstance(rows, dict):
            rows = rows["iocs"]

    elif path.suffix.lower() == ".csv":
        with path.open(
            encoding="utf-8-sig", newline=""
        ) as f:
            rows = list(csv.DictReader(f))

    else:
        raise ValueError("Unsupported IOC file")

    result = []

    for n, row in enumerate(rows):
        row = dict(row)

        value = row.get("ioc") or row.get("indicator")
        kind = norm_type(
            row.get("ioc_type") or row.get("type")
        )

        row["ioc"] = value
        row["ioc_type"] = kind
        row["source"] = row.get("source") or "unknown"

        row["_key"] = (
            str(row["source"]),
            str(row.get("id") or n)
        )

        result.append(row)

    return result


def read_zeek(path):
    if not path.exists():
        return []

    fields = None
    rows = []

    with path.open(
        encoding="utf-8", errors="replace"
    ) as f:

        for number, line in enumerate(f, 1):
            line = line.rstrip("\r\n")

            if not line:
                continue

            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue

            if line.startswith("#"):
                continue

            if line.startswith("{"):
                row = json.loads(line)

            elif fields:
                values = line.split("\t")
                row = dict(zip(fields, values))

            else:
                raise ValueError(
                    f"Invalid log: {path}:{number}"
                )

            row["_line"] = number
            rows.append(row)

    return rows


def list_values(value):
    if isinstance(value, list):
        return value

    if value in (None, "", "-", "(empty)"):
        return []

    return str(value).split(",")


def build_indexes(iocs):
    indexes = defaultdict(lambda: defaultdict(list))
    valid = set()

    def add(kind, key, row):
        indexes[kind][key].append(row)
        valid.add(row["_key"])

    for row in iocs:
        value = row["ioc"]
        kind = row["ioc_type"]

        if kind == "ip":
            key = norm_ip(value)
            if key:
                add("ip", key, row)

        elif kind == "ip:port":
            key = parse_endpoint(value)
            if key:
                add("endpoint", key, row)

        elif kind in ("domain", "hostname"):
            key = norm_domain(value)
            if key:
                add("domain", key, row)

        elif kind == "url":
            key = parse_url(value)

            if key:
                add("url", key, row)

                _, host, port, _, _ = key

                if norm_ip(host):
                    add("url_ip", host, row)
                    add(
                        "url_endpoint",
                        (host, port),
                        row
                    )
                else:
                    add("url_domain", host, row)

        elif kind in ("md5", "sha1", "sha256", "hash"):
            value = str(value or "").lower().strip()

            expected = {
                32: "md5",
                40: "sha1",
                64: "sha256"
            }

            actual = expected.get(len(value))

            if (
                actual
                and all(c in "0123456789abcdef" for c in value)
                and kind in (actual, "hash")
            ):
                row["ioc_type"] = actual
                add(actual, value, row)

    return indexes, valid


def domain_candidates(domain):
    domain = norm_domain(domain)

    if not domain:
        return

    yield domain, True

    parts = domain.split(".")

    for i in range(1, len(parts) - 1):
        yield ".".join(parts[i:]), False


def score_match(ioc, match_type, context):
    source = str(ioc["source"]).lower()

    sw = SOURCE_WEIGHTS.get(source, 20)
    tw = TYPE_WEIGHTS[match_type]

    confidence = ioc.get("confidence")

    try:
        confidence = float(confidence)
        cw = round(max(0, min(100, confidence)) * 0.2)
    except (ValueError, TypeError):
        cw = 0

    score = min(100, sw + tw + cw)

    if context:
        score = min(score, 49)

    severity = (
        "high" if score >= 75
        else "medium" if score >= 50
        else "low"
    )

    return score, severity, {
        "source_weight": sw,
        "match_weight": tw,
        "confidence_bonus": cw,
        "context_cap_applied": context
    }


def run(args):
    iocs = load_iocs(args.iocs)
    indexes, valid = build_indexes(iocs)

    zeek = Path(args.zeek_dir)
    output = Path(args.output_dir)

    output.mkdir(parents=True, exist_ok=True)

    logs = {
        name: read_zeek(zeek / f"{name}.log")
        for name in ("conn", "dns", "http", "files")
    }

    allow = set()

    if args.allowlist:
        allow = {
            line.strip().lower().rstrip(".")
            for line in Path(args.allowlist).read_text().splitlines()
            if line.strip() and not line.startswith("#")
        }

    detections = []
    context = []
    seen = set()

    checked_types = set()

    def emit(ioc, match_type, value, field, log, row, derived=False):
        value_text = str(value).lower().rstrip(".")

        if any(
            value_text == a or value_text.endswith("." + a)
            for a in allow
        ):
            return

        identity = (
            ioc["_key"],
            log,
            row["_line"],
            field,
            value_text,
            match_type
        )

        if identity in seen:
            return

        seen.add(identity)

        score, severity, reason = score_match(
            ioc, match_type, derived
        )

        event = {
            "match_id": hashlib.sha256(
                repr(identity).encode()
            ).hexdigest()[:24],

            "dataset": args.dataset,
            "ti_event": (
                "ioc_context" if derived
                else "ioc_match"
            ),

            "ioc_id": ioc.get("id"),
            "ioc_key": list(ioc["_key"]),
            "ioc": ioc["ioc"],
            "ioc_type": ioc["ioc_type"],
            "ioc_source": ioc["source"],
            "source": ioc["source"],

            "original_ioc_ref": ioc.get("original_ioc_ref"),
            "confidence": ioc.get("confidence"),
            "threat_type": ioc.get("threat_type"),
            "malware": ioc.get("malware"),

            "match_type": match_type,
            "matched_value": value,
            "matched_field": field,

            "is_derived_context": derived,
            "evidence_source": log + ".log",
            "evidence_line": row["_line"],

            "timestamp": row.get("ts"),
            "uid": row.get("uid"),
            "fuid": row.get("fuid"),

            "src_ip": row.get("id.orig_h"),
            "src_port": row.get("id.orig_p"),
            "dst_ip": row.get("id.resp_h"),
            "dst_port": row.get("id.resp_p"),

            "score": score,
            "severity": severity,
            "score_reason": reason
        }

        target = context if derived else detections
        target.append(event)

    def check_ip(value, field, log, row):
        ip = norm_ip(value)

        if not ip:
            return

        checked_types.add("ip")

        for ioc in indexes["ip"].get(ip, []):
            emit(ioc, "EXACT_IP", ip, field, log, row)

        for ioc in indexes["url_ip"].get(ip, []):
            emit(
                ioc, "URL_IP_CONTEXT",
                ip, field, log, row, True
            )

    def check_domain(value, field, log, row):
        domain = norm_domain(value)

        if not domain:
            return

        if norm_ip(domain):
            check_ip(domain, field, log, row)
            return

        checked_types.update(("domain", "hostname"))

        for candidate, exact in domain_candidates(domain):

            for ioc in indexes["domain"].get(candidate, []):
                emit(
                    ioc,
                    "EXACT_DOMAIN" if exact else "SUBDOMAIN",
                    domain, field, log, row
                )

            for ioc in indexes["url_domain"].get(candidate, []):
                emit(
                    ioc, "URL_HOST_CONTEXT",
                    domain, field, log, row, True
                )

    # Connection evidence
    for row in logs["conn"]:

        for direction in ("orig", "resp"):
            field = f"id.{direction}_h"

            ip = norm_ip(row.get(field))
            port = norm_port(
                row.get(f"id.{direction}_p")
            )

            check_ip(ip, field, "conn", row)

            if ip and port is not None:

                checked_types.add("ip:port")

                endpoint = (ip, port)
                value = f"{ip}:{port}"

                endpoint_field = (
                    f"id.{direction}_h:"
                    f"id.{direction}_p"
                )

                for ioc in indexes["endpoint"].get(endpoint, []):
                    emit(
                        ioc, "EXACT_IP_PORT",
                        value, endpoint_field,
                        "conn", row
                    )

                for ioc in indexes["url_endpoint"].get(endpoint, []):
                    emit(
                        ioc, "URL_ENDPOINT_CONTEXT",
                        value, endpoint_field,
                        "conn", row, True
                    )

    # DNS queries and answers
    for row in logs["dns"]:

        check_domain(
            row.get("query"), "query", "dns", row
        )

        for answer in list_values(row.get("answers")):

            if norm_ip(answer):
                check_ip(answer, "answers", "dns", row)

            else:
                check_domain(
                    answer, "answers", "dns", row
                )

    # HTTP host and full URL evidence
    for row in logs["http"]:

        host = row.get("host")
        uri = row.get("uri")

        if not host or host == "-":
            continue

        try:
            parsed_host = urlsplit("//" + host).hostname
        except ValueError:
            continue

        check_domain(parsed_host, "host", "http", row)

        if not uri or uri == "-":
            continue

        # http.log describes observed plaintext HTTP.
        # Do not infer HTTPS solely from a port number.
        if uri.startswith("http://"):
            full_url = uri

        elif uri.startswith("/"):
            authority = host

            try:
                explicit_port = urlsplit("//" + host).port
                observed_port = norm_port(row.get("id.resp_p"))

                if (
                    explicit_port is None
                    and observed_port not in (None, 80)
                ):
                    authority = f"{host}:{observed_port}"

            except ValueError:
                continue

            full_url = "http://" + authority + uri

        else:
            continue

        key = parse_url(full_url)

        if key:
            checked_types.add("url")

            for ioc in indexes["url"].get(key, []):
                emit(
                    ioc, "EXACT_URL",
                    full_url, "host+uri", "http", row
                )

    # File hashes: evidence must exist in files.log
    for row in logs["files"]:

        for field, length in (
            ("md5", 32),
            ("sha1", 40),
            ("sha256", 64)
        ):
            value = str(
                row.get(field) or ""
            ).lower().strip()

            if (
                len(value) != length
                or not all(c in "0123456789abcdef" for c in value)
            ):
                continue

            checked_types.add(field)

            for ioc in indexes[field].get(value, []):
                emit(
                    ioc, "EXACT_HASH",
                    value, field, "files", row
                )

    # Coverage: original records only
    matched = {
        tuple(event["ioc_key"])
        for event in detections
    }

    supported_types = {
        "ip", "ip:port", "domain", "hostname",
        "url", "md5", "sha1", "sha256"
    }

    coverage = defaultdict(Counter)

    for ioc in iocs:

        kind = ioc["ioc_type"]
        key = ioc["_key"]

        coverage[kind]["total"] += 1

        if kind not in supported_types:
            coverage[kind]["unsupported"] += 1

        elif key not in valid:
            coverage[kind]["invalid"] += 1

        elif kind not in checked_types and key not in matched:
            coverage[kind]["no_telemetry"] += 1

        else:
            coverage[kind]["checked"] += 1

            if key in matched:
                coverage[kind]["matched"] += 1
            else:
                coverage[kind]["unmatched"] += 1

    totals = Counter()

    for counts in coverage.values():
        totals.update(counts)

    checked = totals["checked"]

    summary = {
        "dataset": args.dataset,
        "original_ioc_records": len(iocs),

        "log_records": {
            name: len(rows)
            for name, rows in logs.items()
        },

        "detection_events": len(detections),
        "unique_matched_iocs": len(matched),

        "context_associations": len(context),

        "unique_context_observables": len({
            (event["match_type"], event["matched_value"])
            for event in context
        }),

        "matches_by_type": dict(Counter(
            event["match_type"]
            for event in detections
        )),

        "coverage": dict(totals),

        "coverage_by_type": {
            kind: dict(counts)
            for kind, counts in coverage.items()
        },

        "coverage_percent": round(
            checked / len(iocs) * 100, 4
        ) if iocs else None,

        "match_rate_percent": round(
            totals["matched"] / checked * 100, 4
        ) if checked else None
    }

    for filename, data in (
        ("detections.json", detections),
        ("derived_context.json", context),
        ("coverage.json", summary)
    ):
        (output / filename).write_text(
            json.dumps(
                data, indent=2, ensure_ascii=False
            ),
            encoding="utf-8"
        )

    # JSON lines compatible with Wazuh log ingestion
    # Overwrite rather than append duplicate alerts.
    with (output / "ti_alerts.json").open(
        "w", encoding="utf-8"
    ) as f:

        for event in detections:
            f.write(json.dumps(event) + "\n")

    print(json.dumps(summary, indent=2))
    print("Output directory:", output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--iocs",
        default=str(ROOT / "data" / "threat_intel.db")
    )

    parser.add_argument("--zeek-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--allowlist")

    parser.add_argument(
        "--dataset",
        default="UNSPECIFIED"
    )

    run(parser.parse_args())
