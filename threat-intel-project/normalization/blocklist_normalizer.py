
import json
import hashlib
import ipaddress
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

INPUT = ROOT / "data/blocklist_raw.json"
OUTPUT = ROOT / "data/blocklist_normalized.json"

raw = json.loads(INPUT.read_text(encoding="utf-8"))

source = "Blocklist.de"

normalized = []
seen = set()
invalid = 0
duplicates = 0

for value in raw["records"]:

    try:
        ip = ipaddress.ip_address(value.strip())

        if not ip.is_global:
            invalid += 1
            continue

        ip = str(ip)

    except ValueError:
        invalid += 1
        continue

    if ip in seen:
        duplicates += 1
        continue

    seen.add(ip)

    ioc_id = hashlib.sha256(
        f"{source}|ip|{ip}".encode()
    ).hexdigest()

    normalized.append({
        "id": ioc_id,
        "ioc": ip,
        "ioc_type": "ip",
        "source": source,
        "threat_type": "reported_abusive_activity",
        "malware": None,
        "confidence": None,
        "first_seen": None,
        "last_seen": None,
        "reporter": source,
        "tags": [
            "blocklist",
            "reported-abuse"
        ]
    })

if not normalized:
    raise RuntimeError("No valid IP indicators")

normalized.sort(key=lambda row: row["ioc"])

temp = OUTPUT.with_suffix(".tmp")

temp.write_text(
    json.dumps(normalized, indent=2),
    encoding="utf-8"
)

temp.replace(OUTPUT)

print("===== BLOCKLIST NORMALIZATION =====")
print("Raw records:", len(raw["records"]))
print("Normalized IPs:", len(normalized))
print("Invalid/non-public:", invalid)
print("Duplicates:", duplicates)
print("Saved:", OUTPUT)
