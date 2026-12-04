
import json
from pathlib import Path
from ipaddress import ip_address

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "network"

FILES = {
    "connections": DATA / "connections.json",
    "dns": DATA / "dns_queries.json",
}

def validate_record(record, kind):
    errors = []

    required = [
        "timestamp", "timestamp_unix", "uid",
        "src_ip", "src_port", "dst_ip",
        "dst_port", "protocol"
    ]

    if kind == "dns":
        required += ["domain", "query_type", "answers"]
    else:
        required += ["conn_state"]

    for field in required:
        if field not in record:
            errors.append(f"missing_{field}")

    if record.get("timestamp_unix") is not None:
        if not isinstance(record["timestamp_unix"], (int, float)):
            errors.append("invalid_timestamp_unix")

    for field in ("src_ip", "dst_ip"):
        value = record.get(field)
        if value not in (None, "-"):
            try:
                ip_address(value)
            except ValueError:
                errors.append(f"invalid_{field}")

    for field in ("src_port", "dst_port"):
        value = record.get(field)
        if value is not None:
            if not isinstance(value, int) or not 0 <= value <= 65535:
                errors.append(f"invalid_{field}")

    if kind == "dns" and not isinstance(record.get("answers"), list):
        errors.append("invalid_answers")

    return errors


def main():
    for kind, path in FILES.items():
        records = json.loads(path.read_text(encoding="utf-8"))

        invalid = 0
        missing_uid = 0
        missing_timestamp = 0
        error_counts = {}

        for record in records:
            errors = validate_record(record, kind)

            if errors:
                invalid += 1

            if not record.get("uid"):
                missing_uid += 1

            if record.get("timestamp") is None:
                missing_timestamp += 1

            for error in errors:
                error_counts[error] = error_counts.get(error, 0) + 1

        print(f"\n--- {kind.upper()} ---")
        print(f"Total records: {len(records)}")
        print(f"Records with validation errors: {invalid}")
        print(f"Missing UID: {missing_uid}")
        print(f"Missing timestamp: {missing_timestamp}")
        print(f"Error details: {error_counts}")


if __name__ == "__main__":
    main()
