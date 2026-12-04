"""Run the Person 2 matcher against the isolated synthetic Week 2 fixtures.

This is a validation demo, not an official threat-intel result. It writes only
person2_synthetic_validation.json and person2_synthetic_coverage.json.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "network"))
from zeek_detection_engine import match_iocs, normalize_type

IOC_FILE = ROOT / "data" / "iocs" / "synthetic_week2_iocs.json"
DNS_FILE = ROOT / "data" / "network" / "synthetic_week2_dns.json"
CONN_FILE = ROOT / "data" / "network" / "synthetic_week2_connections.json"
OUT_DIR = ROOT / "results"


def read_json(path):
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def main():
    iocs = read_json(IOC_FILE)
    for ioc in iocs:
        ioc["normalized_type"] = normalize_type(ioc.get("ioc_type"))
        ioc["matching_value"] = ioc.get("ioc")
        ioc["is_derived"] = False

    dns = read_json(DNS_FILE)
    for event in dns:
        event["query"] = event.get("domain")

    connections = read_json(CONN_FILE)
    for event in connections:
        event.update({
            "id.orig_h": event.get("src_ip"),
            "id.orig_p": event.get("src_port"),
            "id.resp_h": event.get("dst_ip"),
            "id.resp_p": event.get("dst_port"),
            "proto": event.get("protocol"),
        })

    detections, coverage, contexts = match_iocs(
        iocs, {"dns.log": dns, "conn.log": connections}
    )
    for row in detections:
        row["dataset_label"] = "SYNTHETIC_VALIDATION"
    coverage["dataset_label"] = "SYNTHETIC_VALIDATION"
    coverage["fixture_ioc_records"] = len(iocs)
    coverage["fixture_dns_records"] = len(dns)
    coverage["fixture_connection_records"] = len(connections)
    coverage["notice"] = (
        "Controlled synthetic fixture only. These detections must not be presented "
        "as findings from the official PCAP or production IOC feeds."
    )

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    detection_path = OUT_DIR / "person2_synthetic_validation.json"
    coverage_path = OUT_DIR / "person2_synthetic_coverage.json"
    detection_path.write_text(json.dumps(detections, indent=2), encoding="utf-8")
    coverage_path.write_text(json.dumps(coverage, indent=2), encoding="utf-8")
    print("Dataset: SYNTHETIC_VALIDATION")
    print(f"Fixture IOC records: {len(iocs)}")
    print(f"DNS records: {len(dns)}; connection records: {len(connections)}")
    print(f"Positive match events: {len(detections)}")
    print(f"Context-only derived matches: {len(contexts)}")
    print(f"Detection output: {detection_path}")
    print(f"Coverage output: {coverage_path}")
    print("Do not combine these files with official detections.")
    if not detections:
        raise SystemExit("Validation fixture unexpectedly produced zero matches.")


if __name__ == "__main__":
    main()
