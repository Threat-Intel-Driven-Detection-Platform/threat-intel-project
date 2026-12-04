
import json
import os
import subprocess
import sys
from collections import defaultdict
from pathlib import Path


def run_mitre_analysis(base, upload_id, conn_rows,
                       dns_rows, http_rows, detections):
    matcher = (
        Path(__file__).resolve().parents[2]
        / "MITRE_600IOC_Integration"
        / "code"
        / "mitre_multi_matcher.py"
    )

    if not matcher.is_file():
        raise FileNotFoundError("MITRE matcher not found")

    input_file = base / "mitre_input.jsonl"
    output_file = base / "dynamic_mitre.json"

    domain_context = load_domain_context()
    intel_by_uid = defaultdict(list)

    for d in detections:
        if d.get("uid"):
            intel_by_uid[d["uid"]].append(d)

    with input_file.open("w", encoding="utf-8") as out:
        for log_name, rows in (
            ("conn.log", conn_rows),
            ("dns.log", dns_rows),
            ("http.log", http_rows),
        ):
            for i, row in enumerate(rows):
                event = dict(row)
                event["match_id"] = (
                    f"{upload_id}:{log_name}:{i}"
                )
                event["evidence_source"] = log_name
                event["linked_iocs"] = [
                    d.get("indicator")
                    for d in intel_by_uid.get(
                        row.get("uid"), []
                    )
                ]

                labels = sorted({
                    str(d["threat_type"])
                    for d in intel_by_uid.get(
                        row.get("uid"), []
                    )
                    if d.get("threat_type")
                })
                domain = str(
                    row.get("query") if log_name == "dns.log"
                    else row.get("host") if log_name == "http.log"
                    else ""
                ).strip().lower().rstrip(".")

                if log_name in ("dns.log", "http.log"):
                    labels = sorted(domain_context.get(domain, set()))
                    if labels:
                        event["linked_iocs"].append(domain)

                event["threat_type"] = ",".join(labels)

                if log_name == "http.log":
                    event["resp_bytes"] = (
                        row.get("response_body_len", 0)
                    )

                out.write(
                    json.dumps(event, ensure_ascii=False)
                    + "\n"
                )

    command = [
        sys.executable,
        str(matcher),
        "--alerts", str(input_file),
        "--out", str(output_file),
        "--dataset", upload_id,
    ]

    cidrs = os.getenv("GAK_INTERNAL_CIDRS", "")
    for cidr in cidrs.split(","):
        if cidr.strip():
            command.extend([
                "--internal-cidr", cidr.strip()
            ])

    proc = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=300,
    )

    if proc.returncode != 0:
        raise RuntimeError(
            (proc.stderr or proc.stdout)[-2000:]
        )

    result = json.loads(
        output_file.read_text(encoding="utf-8")
    )

    result["input_kind"] = "zeek_pcap_evidence"
    result["wazuh_verified"] = False
    result["direction_configured"] = bool(cidrs.strip())

    return result


def load_domain_context():
    import sqlite3
    from .workspace import get_db_path

    db = get_db_path()
    con = sqlite3.connect(
        db.resolve().as_uri() + "?mode=ro",
        uri=True
    )

    try:
        rows = con.execute(
            "SELECT ioc, threat_type FROM iocs "
            "WHERE lower(ioc_type) IN "
            "('domain','hostname','fqdn') "
            "AND threat_type IS NOT NULL"
        )

        index = defaultdict(set)

        for value, threat in rows:
            name = str(value or "").strip().lower().rstrip(".")
            if name:
                index[name].add(str(threat).strip().lower())

        return index

    finally:
        con.close()
